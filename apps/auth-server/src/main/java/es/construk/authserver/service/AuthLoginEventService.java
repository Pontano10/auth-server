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

  /** Failed password attempts within the window after which the next sign-in is challenged; 0 off. */
  @Value("${identity.risk.failed-burst:5}")
  private int failedBurst = 5;

  @Value("${identity.risk.failed-window-minutes:30}")
  private int failedWindowMinutes = 30;

  /** Challenge sign-ins whose User-Agent names a script or HTTP library instead of a browser. */
  @Value("${identity.risk.automated-agents:true}")
  private boolean automatedAgents = true;

  private static final java.util.regex.Pattern AUTOMATED_AGENT =
      java.util.regex.Pattern.compile(
          "curl/|wget/|python-requests|python-urllib|aiohttp|httpx|go-http-client|apache-httpclient"
              + "|java-http-client|libwww-perl|scrapy|node-fetch|axios/|phantomjs|selenium",
          java.util.regex.Pattern.CASE_INSENSITIVE);

  static boolean automatedAgent(String ua) {
    return ua != null && AUTOMATED_AGENT.matcher(ua).find();
  }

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
   * network address has ever been seen for them, when a burst of failed passwords precedes it, or
   * when the User-Agent is a script or HTTP library. Hashes only: nothing readable is compared.
   * Without a verified mailbox there is nothing to send a code to, so the sign-in is not
   * challenged. Returns true at most once per decision; the caller keeps the answer for the whole
   * flow. A challenge only asks for a second factor; it never blocks.
   */
  @Transactional
  public boolean requireRiskStepUp(String userId, String ip, String ua) {
    if (!riskStepUp) return false;
    var user = users.findById(userId).orElse(null);
    if (user == null || !user.isEmailVerified() || user.getEmail() == null) return false;
    byte[] ipHash = hash(ip);
    byte[] uaHash = hash(ua);
    String signal = null;
    if (ipHash != null
        && uaHash != null
        && successRepo.existsByUserId(userId)
        && !successRepo.existsByUserIdAndUaHash(userId, uaHash)
        && !successRepo.existsByUserIdAndIpHash(userId, ipHash)) signal = "NEW_BROWSER_AND_NETWORK";
    else if (failedBurst > 0
        && eventsRepo.countByUserIdAndKindAndSuccessFalseAndCreatedAtAfter(
                userId,
                es.construk.authserver.jpa.entity.AuthEventKind.PASSWORD,
                java.time.Instant.now().minus(java.time.Duration.ofMinutes(failedWindowMinutes)))
            >= failedBurst) signal = "FAILED_BURST";
    else if (automatedAgents && automatedAgent(ua)) signal = "AUTOMATED_AGENT";
    if (signal == null) return false;
    audit.record("RISK_STEP_UP", "USER", userId, null, signal);
    return true;
  }

  /** Failed passwords recorded for this person since the instant, whatever their source. */
  @Transactional(readOnly = true)
  public long passwordFailuresSince(String userId, java.time.Instant since) {
    return eventsRepo.countByUserIdAndKindAndSuccessFalseAndCreatedAtAfter(
        userId, es.construk.authserver.jpa.entity.AuthEventKind.PASSWORD, since);
  }

  /** Whether this person has ever completed a sign-in from this network address. */
  @Transactional(readOnly = true)
  public boolean knownNetwork(String userId, String ip) {
    byte[] ipHash = hash(ip);
    return ipHash != null && successRepo.existsByUserIdAndIpHash(userId, ipHash);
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
    logSuccessLogin(userId, clientId, ip, ua, deviceId, imei, appVersion, null);
  }

  /** AR-8: con el {@code sid} del token de identidad, para cruzarlo con lo que anota la aplicación. */
  @Transactional
  public void logSuccessLogin(
      String userId,
      String clientId,
      String ip,
      String ua,
      String deviceId,
      String imei,
      String appVersion,
      String sid) {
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
        clip(ua, 256),
        clip(sid, 36));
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
