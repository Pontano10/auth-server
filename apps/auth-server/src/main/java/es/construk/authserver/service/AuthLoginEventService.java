package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.AuthLoginEventRepository;
import es.construk.authserver.jpa.repository.AuthSuccessLoginRepository;
import jakarta.annotation.PostConstruct;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthLoginEventService {
  private final AuthLoginEventRepository eventsRepo;
  private final AuthSuccessLoginRepository successRepo;
  private final es.construk.authserver.jpa.repository.UserRepository users;
  private final es.construk.authserver.service.mail.IdentityMailService mail;
  private final AuditLogService audit;

  @Value("${identity.notifications.new-sign-in:true}")
  private boolean newSignInAlerts = true;

  @Value("${identity.risk.step-up:true}")
  private boolean riskStepUp = true;

  @Value("${app.pepper}")
  private String pepper; // para hash ip/ua/device

  @PostConstruct
  void validatePepper() {
    if (pepper == null || pepper.length() < 32)
      throw new IllegalArgumentException("AUTH_AUDIT_PEPPER must contain at least 32 characters");
  }

  public AuthLoginEventService(
      AuthLoginEventRepository eventsRepo,
      AuthSuccessLoginRepository successRepo,
      es.construk.authserver.jpa.repository.UserRepository users,
      es.construk.authserver.service.mail.IdentityMailService mail,
      AuditLogService audit) {
    this.eventsRepo = eventsRepo;
    this.successRepo = successRepo;
    this.users = users;
    this.mail = mail;
    this.audit = audit;
  }

  /**
   * A sign-in is unusual when the person has signed in before but neither this browser nor this
   * network address has ever been seen for them. Hashes only: nothing readable is compared. Without
   * a verified mailbox there is nothing to send a code to, so the sign-in is not challenged.
   * Returns true at most once per decision; the caller keeps the answer for the whole flow.
   */
  @Transactional
  public boolean requireRiskStepUp(String userId, String ip, String ua) {
    if (!riskStepUp) return false;
    byte[] ipHash = hash(ip);
    byte[] uaHash = hash(ua);
    if (ipHash == null || uaHash == null || !successRepo.existsByUserId(userId)) return false;
    var user = users.findById(userId).orElse(null);
    if (user == null || !user.isEmailVerified() || user.getEmail() == null) return false;
    if (successRepo.existsByUserIdAndUaHash(userId, uaHash)
        || successRepo.existsByUserIdAndIpHash(userId, ipHash)) return false;
    audit.record("RISK_STEP_UP", "USER", userId, null, null);
    return true;
  }

  @Transactional
  public void logEvent(
      String userId,
      String clientId,
      String kind,
      boolean ok,
      String reason,
      String ip,
      String ua) {
    eventsRepo.insertNative(
        userId, clientId, kind, ok, reason, hash(ip), hash(ua), clip(ip, 45), clip(ua, 256));
    es.construk.authserver.ops.AuthMetrics.factor(kind, ok, reason);
  }

  @Transactional
  public void logSuccessLogin(
      String userId,
      String clientId,
      String ip,
      String ua,
      String deviceId,
      String imei,
      String appVersion) {
    byte[] uaHash = hash(ua);
    // Only a user who has signed in before and now shows an unseen browser gets an alert; a
    // first sign-in is the account being set up, not a surprise.
    boolean unseen =
        newSignInAlerts
            && uaHash != null
            && successRepo.existsByUserId(userId)
            && !successRepo.existsByUserIdAndUaHash(userId, uaHash);
    successRepo.insertNative(
        userId,
        clientId,
        hash(ip),
        uaHash,
        hash(deviceId),
        hash(imei),
        clip(appVersion, 64),
        clip(ip, 45),
        clip(ua, 256));
    if (unseen)
      users
          .findById(userId)
          .ifPresent(
              user ->
                  mail.newSignIn(
                      user,
                      clientId,
                      ua,
                      java.time.Instant.now()));
  }

  private static String clip(String s, int max) {
    return s == null ? null : s.substring(0, Math.min(max, s.length()));
  }

  private byte[] hash(String s) {
    if (s == null) return null;
    try {
      var mac = javax.crypto.Mac.getInstance("HmacSHA256");
      mac.init(
          new javax.crypto.spec.SecretKeySpec(
              pepper.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      return mac.doFinal(s.getBytes(StandardCharsets.UTF_8));
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException("HmacSHA256 not available", e);
    }
  }
}
