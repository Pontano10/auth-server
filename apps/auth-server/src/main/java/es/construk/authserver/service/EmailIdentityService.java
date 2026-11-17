package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
@Transactional(isolation = Isolation.READ_COMMITTED)
public class EmailIdentityService {
  private final UserRepository users;
  private final IdentityNotificationRepository notifications;
  private final FactorRecoveryCodeRepository recoveryCodes;
  private final IdentityMailService mail;
  private final RecentIdentityAuthentication recentAuthentication;
  private final AuthorizationRevocationService revocations;
  private final AuditLogService audit;
  private final UserLifecycleEvents events;

  public record Status(
      String email,
      boolean verified,
      Instant verifiedAt,
      long emailVersion,
      String challengeId,
      Instant expiresAt) {}

  @Transactional(readOnly = true)
  public Status status(String userId) {
    return status(user(userId), null, null);
  }

  public Status request(String userId) {
    var user = locked(userId);
    recentAuthentication.require(userId, false);
    if (user.isEmailVerified()) return status(user, null, null);
    var now = Instant.now();
    if (user.getEmailVerificationRequestedAt() != null
        && user.getEmailVerificationRequestedAt().plusSeconds(30).isAfter(now)) throw limited();
    if (user.getEmailVerificationWindowStartedAt() == null
        || !user.getEmailVerificationWindowStartedAt().plusSeconds(3600).isAfter(now)) {
      user.setEmailVerificationWindowStartedAt(now);
      user.setEmailVerificationRequestCount(0);
    }
    if (user.getEmailVerificationRequestCount() >= 5) throw limited();
    notifications.cancelEmailChallenges(
        userId, java.util.List.of(IdentityMailService.EMAIL_VERIFY), now);
    var notification = mail.createVerification(user);
    audit.record("EMAIL_VERIFICATION_REQUEST", "USER", userId, null, null);
    user.setEmailVerificationRequestedAt(now);
    user.setEmailVerificationRequestCount(user.getEmailVerificationRequestCount() + 1);
    return status(user, notification.getId(), notification.getExpiresAt());
  }

  /** Returning false commits failed attempts; the controller chooses HTTP 400 after commit. */
  public boolean confirm(String userId, String challengeId, String code) {
    var user = locked(userId);
    if (!mail.verifyEmail(user, challengeId, code)) {
      audit.record("EMAIL_VERIFICATION_REJECTED", "USER", userId, null, null);
      return false;
    }
    user.setVerifiedEmailVersion(user.getEmailVersion());
    user.setEmailVerifiedAt(Instant.now());
    audit.record("EMAIL_VERIFIED", "USER", userId, null, null);
    events.publish(userId, UserLifecycleEvents.EMAIL_VERIFIED);
    return true;
  }

  public boolean change(String userId, String address) {
    return changeLocked(locked(userId), address);
  }

  /** Caller already locks this user; all edit paths use the same proof/revocation boundary. */
  public boolean changeLocked(User user, String address) {
    String email = address == null || address.isBlank() ? null : address.trim();
    if (Objects.equals(email, user.getEmail())) return false;
    if (emailFactor(user)) recentAuthentication.requireMfa(user.getUserId(), false);
    else recentAuthentication.require(user.getUserId(), true);
    return applyChange(user, email, false);
  }

  /** Only the two-person factor-recovery service calls this after checking both actors. */
  boolean recoverFactorEmailLocked(User user, String email) {
    return applyChange(user, email, true);
  }

  private boolean applyChange(User user, String email, boolean factorRecovery) {
    if (email != null && !IdentityMailService.mailbox(email))
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Correo no válido");
    if (email != null
        && users
            .findByEmail(email)
            .filter(other -> !other.getUserId().equals(user.getUserId()))
            .isPresent())
      throw new ResponseStatusException(HttpStatus.CONFLICT, "El email ya existe");
    notifications.cancelEmailChallenges(
        user.getUserId(),
        java.util.List.of(
            IdentityMailService.MFA,
            IdentityMailService.EMAIL_VERIFY,
            IdentityMailService.PASSWORD_RESET),
        Instant.now());
    if (emailFactor(user)) {
      mail.factorEmailChanging(user);
      recoveryCodes.deleteByUserId(user.getUserId());
    }
    user.setEmail(email);
    if (factorRecovery) revocations.revokeForFactorRecovery(user.getUserId());
    else revocations.revokeForUser(user.getUserId());
    audit.record("EMAIL_CHANGED", "USER", user.getUserId(), null, null);
    events.publish(user.getUserId(), UserLifecycleEvents.EMAIL_CHANGED);
    return true;
  }

  static boolean emailFactor(User user) {
    return user.isEmailFactorEnrolled() || "EMAIL_CODE".equalsIgnoreCase(user.getMfaMethod());
  }

  private User user(String id) {
    return users.findById(id).orElseThrow(EmailIdentityService::missing);
  }

  private User locked(String id) {
    return users.findByUserIdForUpdate(id).orElseThrow(EmailIdentityService::missing);
  }

  private static Status status(User user, String challengeId, Instant expiresAt) {
    return new Status(
        user.getEmail(),
        user.isEmailVerified(),
        user.isEmailVerified() ? user.getEmailVerifiedAt() : null,
        user.getEmailVersion(),
        challengeId,
        expiresAt);
  }

  private static ResponseStatusException missing() {
    return new ResponseStatusException(HttpStatus.NOT_FOUND);
  }

  private static ResponseStatusException limited() {
    return new ResponseStatusException(
        HttpStatus.TOO_MANY_REQUESTS, "Espere antes de solicitar otro código (cinco por hora)");
  }
}
