package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.RegistrationRequest;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.authserver.service.mail.MailNotifier;
import es.construk.authserver.service.mail.RegistrationMail;
import es.construk.authserver.web.RateLimitStore;
import es.construk.authserver.web.SharedStateKeyHasher;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

/**
 * Open registration (P2.13, docs/plan/REGISTRO_ABIERTO.md). Two steps, mailbox first: the public
 * request only stores an encrypted intent in the outbox, so its answer cannot depend on whether the
 * address has an account; the worker then sends either a confirmation link or a "you already have
 * an account" notice. Username and password are chosen only after the link proves the mailbox.
 */
@Service
@RequiredArgsConstructor
public class SelfRegistrationService implements OutboxHandler {
  public static final String TYPE = "SELF_REGISTRATION_REQUEST";
  public static final Duration TTL = Duration.ofHours(24);
  static final Duration HOUR = Duration.ofHours(1);
  public static final int IP_PER_HOUR = 10;
  public static final int EMAIL_PER_HOUR = 3;
  public static final int APP_PER_HOUR = 300;
  public static final int CONFIRM_IP_PER_HOUR = 20;
  public static final int MAX_BAD_SECRETS = 5;
  private static final Pattern CREDENTIAL =
      Pattern.compile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.[A-Za-z0-9_-]{43}$");

  public enum Status {
    ACCEPTED,
    DISABLED,
    EMAIL,
    TERMS,
    LIMITED
  }

  /** {@code requestId} is set only when accepted: it lets the caller bind the request to its browser. */
  public record Requested(Status status, long retryAfterSeconds, String requestId) {
    Requested(Status status, long retryAfterSeconds) {
      this(status, retryAfterSeconds, null);
    }
  }

  public enum Outcome {
    CREATED,
    INVALID,
    USERNAME,
    PASSWORD,
    LIMITED
  }

  /** Outcome of a confirmation; on {@code CREATED} it names the request, account and app. */
  public record Confirmed(Outcome outcome, String requestId, String userId, Long appId) {
    static Confirmed of(Outcome outcome) {
      return new Confirmed(outcome, null, null, null);
    }
  }

  /**
   * {@code linkSecret}: random, chosen when the request is made and sealed in the outbox payload,
   * so every delivery attempt mails the same link. Null only in intents queued by an older
   * version, which fall back to the derived secret.
   */
  private record Intent(
      String appCode,
      String email,
      String termsVersion,
      Instant termsAcceptedAt,
      Instant requestedAt,
      String linkSecret) {
    @Override
    public String toString() {
      return "SelfRegistrationIntent[redacted]";
    }
  }

  private final AppRepository apps;
  private final AppSelfRegistrationRepository configs;
  private final RegistrationRequestRepository requests;
  private final UserRepository users;
  private final RoleRepository roles;
  private final UserRoleRepository userRoles;
  private final PasswordStrengthService strength;
  private final PasswordHistoryService history;
  private final PasswordEncoder encoder;
  private final AuditLogService audit;
  private final MailNotifier mailer;
  private final OutboxStore outbox;
  private final SecretEnvelope envelope;
  private final ObjectMapper json;
  private final RateLimitStore limits;
  private final SharedStateKeyHasher hasher;
  private final TransactionTemplate tx;

  @Value("${oidc.issuer}")
  private String issuer;

  /** What the login page may offer for an app; nothing else about the app is revealed. */
  @Transactional(readOnly = true)
  public java.util.Optional<es.construk.authserver.jpa.entity.AppSelfRegistration> options(Long appId) {
    return configs.findById(appId).filter(c -> c.isEnabled() && c.getDefaultRoleId() != null);
  }

  /** The answer never depends on the address: it is validated locally and queued. */
  @Transactional
  public Requested request(
      String appCode, String email, String acceptedTerms, String remoteAddress) {
    var app = apps.findByCode(appCode).orElse(null);
    var config = app == null ? null : options(app.getId()).orElse(null);
    if (config == null) return new Requested(Status.DISABLED, 0);
    var ip = limits.check(hasher.rateLimitKey("selfreg:ip:" + es.construk.authserver.web.ClientAddressKey.of(remoteAddress)), IP_PER_HOUR, HOUR);
    if (!ip.allowed()) return new Requested(Status.LIMITED, ip.retryAfterSeconds());
    String address = email == null ? "" : email.strip().toLowerCase(Locale.ROOT);
    if (!IdentityMailService.mailbox(address)) return new Requested(Status.EMAIL, 0);
    if (config.getTermsVersion() != null && !config.getTermsVersion().equals(acceptedTerms))
      return new Requested(Status.TERMS, 0);
    var flood = limits.check(hasher.rateLimitKey("selfreg:app:" + app.getId()), APP_PER_HOUR, HOUR);
    if (!flood.allowed()) {
      audit.record("REGISTRATION_FLOOD", "APP", appCode, appCode, null);
      return new Requested(Status.LIMITED, flood.retryAfterSeconds());
    }
    Instant now = Instant.now();
    // Expired requests are purged in batches by RetentionService, not on this public path.
    String id = UUID.randomUUID().toString();
    String key = TYPE + ":" + id;
    outbox.enqueue(
        key,
        TYPE,
        envelope.seal(
            json.writeValueAsString(
                new Intent(
                    appCode,
                    address,
                    config.getTermsVersion(),
                    config.getTermsVersion() == null ? null : now,
                    now,
                    newLinkSecret())),
            context(key)),
        true);
    audit.record("SELF_REGISTRATION_REQUESTED", "APP", appCode, appCode, null);
    return new Requested(Status.ACCEPTED, 0, id);
  }

  @Override
  public String eventType() {
    return TYPE;
  }

  @Override
  @Transactional(propagation = Propagation.NEVER)
  public OutboxStore.Result deliver(OutboxStore.Delivery delivery) {
    String key = delivery.eventKey();
    if (key == null || !key.matches(TYPE + ":[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"))
      return OutboxStore.Result.dead("REGISTRATION_INTENT_INVALID");
    Intent intent;
    try {
      intent = json.readValue(envelope.open(delivery.payload(), context(key)), Intent.class);
      if (intent.appCode() == null || !IdentityMailService.mailbox(intent.email()))
        return OutboxStore.Result.dead("REGISTRATION_INTENT_INVALID");
    } catch (RuntimeException ex) {
      return OutboxStore.Result.dead("REGISTRATION_INTENT_INVALID");
    }
    return prepare(key.substring(TYPE.length() + 1), intent);
  }

  private OutboxStore.Result prepare(String id, Intent intent) {
    var app = apps.findByCode(intent.appCode()).orElse(null);
    if (app == null || options(app.getId()).isEmpty())
      return OutboxStore.Result.suppressed("REGISTRATION_DISABLED");
    String emailHash = hasher.rateLimitKey("selfreg:addr:" + intent.email());
    // The limits are charged once per intent. A retry (SMTP failure, crash) finds the marker and
    // must not be suppressed by its own first charge, whichever branch it took.
    boolean firstAttempt =
        limits.check(hasher.rateLimitKey("selfreg:intent:" + id), 1, Duration.ofDays(1)).allowed();
    if (firstAttempt
        && (!limits.check(emailHash + ":cooldown", 1, Duration.ofSeconds(60)).allowed()
            || !limits.check(emailHash + ":hour", EMAIL_PER_HOUR, HOUR).allowed()))
      return OutboxStore.Result.suppressed("REGISTRATION_EMAIL_LIMIT");
    // Older accounts may keep capitals in the address: compare without case.
    boolean exists = users.findFirstByEmailIgnoreCase(intent.email()).isPresent();
    if (exists) {
      var message = RegistrationMail.alreadyRegistered(app, issuer + "/recover.html");
      return mailer.send(id, intent.email(), message.subject(), message.html(), message.text());
    }
    // Same secret on every retry of this request: a link mailed by an attempt that later failed
    // (SMTP timeout after acceptance) keeps working.
    String secret =
        intent.linkSecret() != null ? intent.linkSecret() : hasher.registrationLinkSecret(id);
    Instant now = Instant.now();
    // A retry never revives its request: if the first attempt already stored it, the row keeps
    // its attempts, expiry and revocation (by a newer request, 5 bad secrets or a hard failure).
    var stored = tx.execute(s -> requests.findById(id).map(r -> r.pending(now)));
    if (stored != null && stored.isPresent()) {
      if (!stored.get()) return OutboxStore.Result.suppressed("REGISTRATION_REQUEST_CLOSED");
      var message = RegistrationMail.confirm(app, issuer + "/register.html#" + id + "." + secret, expiryOf(id));
      return mailer.send(id, intent.email(), message.subject(), message.html(), message.text());
    }
    tx.executeWithoutResult(
        s -> {
          for (var old : requests.findPending(app.getId(), emailHash, now)) old.setRevokedAt(now);
          var row = new RegistrationRequest();
          row.setId(id);
          row.setAppId(app.getId());
          row.setEmailHash(emailHash);
          row.setEmailSealed(envelope.seal(intent.email(), rowContext(id)));
          row.setSecretHash(hash(secret));
          row.setTermsVersion(intent.termsVersion());
          row.setTermsAcceptedAt(intent.termsAcceptedAt());
          row.setAttempts(0);
          row.setCreatedAt(now);
          row.setExpiresAt(now.plus(TTL));
          row.setRevokedAt(null);
          requests.save(row);
        });
    var message = RegistrationMail.confirm(app, issuer + "/register.html#" + id + "." + secret, now.plus(TTL));
    var result = mailer.send(id, intent.email(), message.subject(), message.html(), message.text());
    if (!result.success() && !result.retryable())
      tx.executeWithoutResult(s -> requests.findById(id).ifPresent(r -> r.setRevokedAt(Instant.now())));
    return result;
  }

  private static final java.security.SecureRandom LINK_RANDOM = new java.security.SecureRandom();

  private static String newLinkSecret() {
    byte[] bytes = new byte[32];
    LINK_RANDOM.nextBytes(bytes);
    return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private Instant expiryOf(String id) {
    return tx.execute(s -> requests.findById(id).map(RegistrationRequest::getExpiresAt).orElse(Instant.now().plus(TTL)));
  }

  /** Charges the per-address budget of confirmations; the controller maps it to 429. */
  public RateLimitStore.Decision confirmBudget(String remoteAddress) {
    return limits.check(hasher.rateLimitKey("selfreg:confirm:" + es.construk.authserver.web.ClientAddressKey.of(remoteAddress)), CONFIRM_IP_PER_HOUR, HOUR);
  }

  /** Public: the link secret is the only proof. A wrong, used or expired link all look the same. */
  @Transactional
  public Outcome confirm(String credential, String username, String password, String confirmation) {
    return register(credential, username, password, confirmation).outcome();
  }

  /** Same as {@link #confirm}, also naming the created account so the caller may continue its login. */
  @Transactional
  public Confirmed register(String credential, String username, String password, String confirmation) {
    if (credential == null || !CREDENTIAL.matcher(credential).matches()) return Confirmed.of(Outcome.INVALID);
    Instant now = Instant.now();
    var request = requests.findByIdForUpdate(credential.substring(0, 36)).orElse(null);
    if (request == null || !request.pending(now) || request.getAttempts() >= MAX_BAD_SECRETS)
      return Confirmed.of(Outcome.INVALID);
    if (!MessageDigest.isEqual(
        request.getSecretHash().getBytes(StandardCharsets.UTF_8),
        hash(credential.substring(37)).getBytes(StandardCharsets.UTF_8))) {
      request.setAttempts(request.getAttempts() + 1);
      if (request.getAttempts() >= MAX_BAD_SECRETS) request.setRevokedAt(now);
      return Confirmed.of(Outcome.INVALID);
    }
    var config = options(request.getAppId()).orElse(null);
    var role = config == null ? null : roles.findById(config.getDefaultRoleId()).orElse(null);
    if (role == null || !role.getApp().getId().equals(request.getAppId())) return Confirmed.of(Outcome.INVALID);
    String email;
    try {
      email = envelope.open(request.getEmailSealed(), rowContext(request.getId()));
    } catch (RuntimeException ex) {
      return Confirmed.of(Outcome.INVALID);
    }
    String name = username == null ? "" : username.strip();
    if (!es.construk.authserver.security.UsernamePolicy.valid(name) || users.findByUsername(name).isPresent()) {
      // Each refused username spends one attempt of the link: no unbounded probing of names.
      request.setAttempts(request.getAttempts() + 1);
      if (request.getAttempts() >= MAX_BAD_SECRETS) request.setRevokedAt(now);
      return Confirmed.of(Outcome.USERNAME);
    }
    if (users.findFirstByEmailIgnoreCase(email).isPresent()) return Confirmed.of(Outcome.INVALID);
    if (password == null || password.length() > 256 || !password.equals(confirmation))
      return Confirmed.of(Outcome.PASSWORD);
    try {
      strength.validateOrThrow(password);
    } catch (ResponseStatusException e) {
      return Confirmed.of(Outcome.PASSWORD);
    }
    var user = new User();
    user.setUsername(name);
    user.setEmail(email);
    user.setEmailVerifiedAt(now);
    user.setVerifiedEmailVersion(user.getEmailVersion());
    user.setEnabled(true);
    String hash = encoder.encode(password);
    user.setPasswordHash(hash);
    user.setPasswordChangedAt(now);
    // Flush now: two confirmations racing for one username fail here, inside the call, as 422.
    var saved = users.saveAndFlush(user);
    history.record(saved.getUserId(), hash);
    var link = new UserRole();
    link.setId(new UserRoleId(saved.getUserId(), role.getId()));
    link.setUser(saved);
    link.setRole(role);
    userRoles.save(link);
    request.setConsumedAt(now);
    request.setUserId(saved.getUserId());
    request.setEmailSealed(null);
    String appCode = role.getApp().getCode();
    audit.record("SELF_REGISTRATION_COMPLETED", "USER", saved.getUserId(), appCode, role.getName());
    return new Confirmed(Outcome.CREATED, request.getId(), saved.getUserId(), request.getAppId());
  }

  /** Username of an account this service just created (the controller signs it in). */
  @Transactional(readOnly = true)
  public String usernameOf(String userId) {
    return users.findById(userId).map(User::getUsername).orElseThrow();
  }

  /** P2.19: the new account was signed in in the browser that asked for the link. */
  public void signedIn(Confirmed result) {
    String appCode = apps.findById(result.appId()).map(a -> a.getCode()).orElse(null);
    audit.record("SELF_REGISTRATION_SIGNED_IN", "USER", result.userId(), appCode, null);
  }

  private static String context(String key) {
    return "auth-server/self-registration-intent/v1/" + key;
  }

  private static String rowContext(String id) {
    return "auth-server/self-registration-request/v1/" + id;
  }

  private static String hash(String secret) {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  static ResponseStatusException bad(String field) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_" + field);
  }
}
