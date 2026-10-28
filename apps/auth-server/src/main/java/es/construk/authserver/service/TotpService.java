package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserTotp;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserTotpRepository;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.security.Totp;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Authenticator-app second factor. Self-service enrolment needs a recent password login. */
@Service
@RequiredArgsConstructor
@Transactional(isolation = Isolation.READ_COMMITTED)
public class TotpService {
  public static final String METHOD = "TOTP";
  private static final int MAX_CONFIRMATION_FAILURES = 5;

  private final UserRepository users;
  private final UserTotpRepository totps;
  private final RecentIdentityAuthentication recent;
  private final SecretEnvelope envelope;
  private final AuditLogService audit;
  private final IdentityMailService mail;

  @Value("${identity.totp.issuer:Auth Server}")
  private String issuer = "Auth Server";

  public record Status(boolean enabled, boolean pending) {}

  public record Enrollment(String secret, String uri) {
    @Override
    public String toString() {
      return "TotpEnrollment[redacted]";
    }
  }

  @Transactional(readOnly = true)
  public Status status(String id) {
    var row = totps.findById(id).orElse(null);
    return new Status(row != null && row.getConfirmedAt() != null, row != null && row.getConfirmedAt() == null);
  }

  public Enrollment begin(String id) {
    var user = locked(id);
    recent.require(id, false);
    var existing = totps.findById(id).orElse(null);
    if (existing != null && existing.getConfirmedAt() != null)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "Ya hay una app autenticadora activa");
    String secret = Totp.newSecret();
    var row = existing == null ? new UserTotp() : existing;
    row.setUserId(id);
    row.setSecret(envelope.seal(secret, context(id)));
    row.setCreatedAt(Instant.now());
    row.setConfirmedAt(null);
    row.setLastStep(0);
    row.setFailedConfirmations(0);
    totps.save(row);
    String account = user.getEmail() != null ? user.getEmail() : user.getUsername();
    return new Enrollment(secret, Totp.uri(issuer, account, secret));
  }

  /** Returns false (and counts the failure) when the code is wrong; five failures cancel it. */
  public boolean confirm(String id, String code) {
    var user = locked(id);
    recent.require(id, false);
    var row = totps.findById(id).orElse(null);
    if (row == null || row.getConfirmedAt() != null)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "No hay una inscripción pendiente");
    long step = Totp.match(open(row), code, Instant.now().getEpochSecond());
    if (step < 0) {
      int failures = row.getFailedConfirmations() + 1;
      if (failures >= MAX_CONFIRMATION_FAILURES) totps.delete(row);
      else row.setFailedConfirmations(failures);
      return false;
    }
    row.setConfirmedAt(Instant.now());
    row.setLastStep(step);
    row.setFailedConfirmations(0);
    user.setRequireMfa(true);
    user.setMfaMethod(METHOD);
    audit.record("TOTP_ENABLED", "USER", id, null, null);
    mail.factorChanged(user);
    return true;
  }

  public void disable(String id) {
    var user = locked(id);
    recent.requireMfa(id, false);
    var row = totps.findById(id).orElse(null);
    if (row == null) return;
    totps.delete(row);
    if (row.getConfirmedAt() != null && METHOD.equals(user.getMfaMethod())) {
      boolean mail = user.getEmail() != null && !user.getEmail().isBlank();
      user.setMfaMethod(mail ? "EMAIL_CODE" : null);
      user.setRequireMfa(mail);
    }
    audit.record("TOTP_DISABLED", "USER", id, null, null);
    this.mail.factorChanged(user);
  }

  /** Login check. A time step is accepted once, so a captured code cannot be replayed. */
  public boolean verifyLogin(String id, String code) {
    locked(id);
    var row = totps.findById(id).orElse(null);
    if (row == null || row.getConfirmedAt() == null) return false;
    long step = Totp.match(open(row), code, Instant.now().getEpochSecond());
    if (step <= row.getLastStep()) return false;
    row.setLastStep(step);
    return true;
  }

  private String open(UserTotp row) {
    return envelope.open(row.getSecret(), context(row.getUserId()));
  }

  private static String context(String id) {
    return "totp:" + id;
  }

  private User locked(String id) {
    return users
        .findByUserIdForUpdate(id)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
  }
}
