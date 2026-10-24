package es.construk.authserver.service;

import es.construk.authserver.config.PasswordRecoveryProperties;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.*;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
@Transactional(isolation = Isolation.READ_COMMITTED)
public class PasswordRecoveryService {
  private final UserRepository users;
  private final IdentityNotificationRepository notifications;
  private final IdentityMailService mail;
  private final PasswordRecoveryProperties settings;
  private final PasswordStrengthService strength;
  private final AccountSecurityService security;
  private final PasswordEncoder encoder;
  private final PasswordHistoryService history;
  private final UserAppStateRepository states;
  private final AuthorizationRevocationService revocations;
  private final AuditLogService audit;

  /** Only the worker resolves the account. Public responses never depend on these decisions. */
  public boolean prepare(String id, String username, Instant requestedAt, Instant expiresAt) {
    var now = Instant.now();
    if (!settings.isEnabled()
        || requestedAt == null
        || expiresAt == null
        || requestedAt.isAfter(now)
        || !expiresAt.isAfter(now)
        || !expiresAt.isAfter(requestedAt)
        || expiresAt.isAfter(requestedAt.plusSeconds(1800))) return false;
    var candidate = users.findByUsername(username);
    if (candidate.isEmpty()) return false;
    var user = users.findByUserIdForUpdate(candidate.get().getUserId()).orElse(null);
    if (user == null
        || !user.isEnabled()
        || !user.isEmailVerified()
        || !IdentityMailService.mailbox(user.getEmail())
        || requestedAt.isBefore(user.getPasswordChangedAt())
        || requestedAt.isBefore(user.getEmailVerifiedAt())
        || notifications.existsById(id)) return false;
    // Temporary passwords use an age sentinel, so their change needs the independent epoch time.
    var securityChangedAt = user.getSecurityEpochChangedAt();
    if (securityChangedAt != null && requestedAt.isBefore(securityChangedAt)) return false;
    if (user.getPasswordRecoveryRequestedAt() != null
        && user.getPasswordRecoveryRequestedAt()
            .plusSeconds(settings.getResendSeconds())
            .isAfter(now)) return false;
    if (user.getPasswordRecoveryWindowStartedAt() == null
        || !user.getPasswordRecoveryWindowStartedAt().plusSeconds(3600).isAfter(now)) {
      user.setPasswordRecoveryWindowStartedAt(now);
      user.setPasswordRecoveryRequestCount(0);
    }
    if (user.getPasswordRecoveryRequestCount() >= settings.getRequestsPerHour()) return false;
    notifications.cancelEmailChallenges(
        user.getUserId(), List.of(IdentityMailService.PASSWORD_RESET), now);
    mail.createPasswordReset(user, id, expiresAt);
    user.setPasswordRecoveryRequestedAt(now);
    user.setPasswordRecoveryRequestCount(user.getPasswordRecoveryRequestCount() + 1);
    audit.record("PASSWORD_RECOVERY_REQUEST", "USER", user.getUserId(), null, null);
    return true;
  }

  /** Invalid proof returns null so failed attempts commit; policy errors roll back valid proof. */
  public String confirm(String credential, String password, String confirmation) {
    if (!settings.isEnabled()
        || credential == null
        || !credential.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.[A-Za-z0-9_-]{43}"))
      return null;
    String id = credential.substring(0, 36);
    var candidate = notifications.findById(id).orElse(null);
    if (candidate == null || !IdentityMailService.PASSWORD_RESET.equals(candidate.getPurpose()))
      return null;
    var user = users.findByUserIdForUpdate(candidate.getUserId()).orElse(null);
    if (user == null) return null;
    if (!mail.verifyPasswordReset(user, id, credential.substring(37))) {
      audit.record("PASSWORD_RECOVERY_REJECTED", "USER", candidate.getUserId(), null, null);
      return null;
    }
    if (password == null || password.length() > 256 || !password.equals(confirmation))
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Contraseña no válida");
    strength.validateOrThrow(password);
    security.validateNewPasswordAgainstHistory(user.getUserId(), null, password, encoder);
    String previousHash = user.getPasswordHash();
    user.setPasswordHash(encoder.encode(password));
    user.setPasswordChangedAt(Instant.now());
    history.recordChange(user.getUserId(), previousHash, user.getPasswordHash());
    revocations.revokeForRecovery(user.getUserId());
    notifications.cancelEmailChallenges(
        user.getUserId(),
        List.of(
            IdentityMailService.PASSWORD_RESET,
            IdentityMailService.MFA,
            IdentityMailService.EMAIL_VERIFY),
        Instant.now());
    states.clearPasswordFailures(user.getUserId());
    mail.passwordChanged(user);
    audit.record(
        "PASSWORD_RECOVERED", "USER", user.getUserId(), null, "ALL_SESSIONS_POSSIBLY_COMPROMISED");
    return user.getUserId();
  }
}
