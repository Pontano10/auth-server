package es.construk.authserver.service.mail;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.security.SecurityPolicyService;
import es.construk.authserver.service.*;
import jakarta.mail.internet.InternetAddress;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.HtmlUtils;
import tools.jackson.databind.ObjectMapper;

@Service
public class IdentityMailService implements OutboxHandler {
  @jakarta.persistence.PersistenceContext private jakarta.persistence.EntityManager entityManager;
  public static final String TYPE = "IDENTITY_MAIL";
  public static final String MFA = "MFA_EMAIL";
  public static final String LOGIN = "LOGIN_EMAIL";
  public static final String EMAIL_VERIFY = "EMAIL_VERIFY";
  public static final String PASSWORD_RESET = "PASSWORD_RESET";
  public static final String FACTOR_EMAIL_CHANGED = "FACTOR_EMAIL_CHANGED";
  public static final String FACTOR_CHANGED = "FACTOR_CHANGED";
  public static final String PASSWORD_CHANGED = "PASSWORD_CHANGED";
  public static final String NEW_SIGN_IN = "NEW_SIGN_IN";
  /** ASVS 6.3.5: right password, failed second step. */
  public static final String SECOND_FACTOR_FAILED = "SECOND_FACTOR_FAILED";
  public static final String PASSWORD_EXPIRING = "PASSWORD_EXPIRING";
  public static final String PRIVILEGE_CHANGED = "PRIVILEGE_CHANGED";
  private static final String LOCK = "ACCOUNT_LOCK";
  private static final int MAX_LOGIN_CODES_PER_LIFETIME = 3;
  private static final SecureRandom RANDOM = new SecureRandom();
  private final IdentityNotificationRepository notifications;
  private final UserRepository users;
  private final ClientRepository clients;
  private final SecurityPolicyService policies;
  private final OutboxStore outbox;
  private final SecretEnvelope envelope;
  private final ObjectMapper json;
  private final MailNotifier transport;
  private final SecretKeySpec digestKey;
  private final es.construk.authserver.config.PasswordRecoveryProperties recoverySettings;
  private final es.construk.authserver.config.OidcProperties oidc;
  private es.construk.authserver.jpa.repository.UserProfileRepository profiles;

  /** Language and time zone of each person's mails; without it, Spanish/bilingual and UTC. */
  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setProfiles(es.construk.authserver.jpa.repository.UserProfileRepository profiles) {
    this.profiles = profiles;
  }

  private MailLocale locale(User user) {
    if (profiles == null || user == null) return MailLocale.DEFAULT;
    return MailLocale.of(profiles.findById(user.getUserId()).orElse(null));
  }

  public IdentityMailService(
      IdentityNotificationRepository notifications,
      UserRepository users,
      ClientRepository clients,
      SecurityPolicyService policies,
      OutboxStore outbox,
      SecretEnvelope envelope,
      ObjectMapper json,
      MailNotifier transport,
      @Value("${app.pepper}") String pepper,
      es.construk.authserver.config.PasswordRecoveryProperties recoverySettings,
      es.construk.authserver.config.OidcProperties oidc) {
    this.recoverySettings = recoverySettings;
    this.oidc = oidc;
    this.notifications = notifications;
    this.users = users;
    this.clients = clients;
    this.policies = policies;
    this.outbox = outbox;
    this.envelope = envelope;
    this.json = json;
    this.transport = transport;
    this.digestKey = new SecretKeySpec(pepper.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
  }

  private record Payload(String id, String to, String subject, String html, String text) {
    @Override
    public String toString() {
      return "IdentityMailPayload[redacted]";
    }
  }

  @Override
  public String eventType() {
    return TYPE;
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public String createMfa(String userId, String email, Instant expiresAt) {
    return createMfa(userId, email, expiresAt, null);
  }

  /** {@code originClientId} is the client whose login asked for the code; its app brands the mail. */
  @Transactional(isolation = Isolation.READ_COMMITTED)
  public String createMfa(String userId, String email, Instant expiresAt, String originClientId) {
    var user = users.findByUserIdForUpdate(userId).orElseThrow(IdentityMailService::unavailable);
    if (!user.isEnabled()
        || !Objects.equals(user.getEmail(), email)
        || !mailbox(email)
        || expiresAt == null
        || !expiresAt.isAfter(Instant.now())
        || expiresAt.isAfter(Instant.now().plusSeconds(180))) throw unavailable();
    String id = UUID.randomUUID().toString();
    String code = "%06d".formatted(RANDOM.nextInt(1_000_000));
    var notification = metadata(id, MFA, user, email, expiresAt);
    notification.setCredentialDigest(digest("otp:" + id, code));
    notifications.save(notification);
    enqueue(
        notification,
        email,
        locale(user).english()
            ? OneTimeCodeMail.numericEnglish(
                "sign-in",
                code,
                "It expires 3 minutes after your request.",
                "If you did not try to sign in, ignore this message and change your password.",
                brandOf(originClientId))
            : OneTimeCodeMail.numeric(
                "inicio de sesión",
                code,
                "Caduca en 3 minutos desde tu solicitud.",
                "Si no intentaste iniciar sesión, ignora este mensaje y cambia tu contraseña.",
                brandOf(originClientId)));
    return id;
  }

  /**
   * Sign-in code for the passwordless e-mail login: eight digits, ten minutes, five attempts. A
   * separate purpose from MFA so that using it never enrolls the e-mail as a second factor.
   */
  @Transactional(isolation = Isolation.READ_COMMITTED)
  public String createLoginCode(
      String userId, String email, Instant expiresAt, String originClientId) {
    var user = users.findByUserIdForUpdate(userId).orElseThrow(IdentityMailService::unavailable);
    if (!user.isEnabled()
        || !user.isEmailVerified()
        || !Objects.equals(user.getEmail(), email)
        || !mailbox(email)
        || expiresAt == null
        || !expiresAt.isAfter(Instant.now())
        || expiresAt.isAfter(Instant.now().plusSeconds(600))) throw unavailable();
    // Count cancelled and consumed codes too, while holding the user lock.
    if (notifications.countByUserIdAndPurposeAndExpiresAtAfter(userId, LOGIN, Instant.now())
        >= MAX_LOGIN_CODES_PER_LIFETIME) return null;
    String id = UUID.randomUUID().toString();
    String code = "%08d".formatted(RANDOM.nextInt(100_000_000));
    var notification = metadata(id, LOGIN, user, email, expiresAt);
    notification.setCredentialDigest(digest("login:" + id, code));
    notifications.save(notification);
    enqueue(
        notification,
        email,
        locale(user).english()
            ? OneTimeCodeMail.numericEnglish(
                "access",
                code,
                "It expires 10 minutes after your request.",
                "If you did not ask to sign in, ignore this message: without this code nobody can"
                    + " enter your account.",
                brandOf(originClientId))
            : OneTimeCodeMail.numeric(
                "acceso",
                code,
                "Caduca en 10 minutos desde tu solicitud.",
                "Si no has pedido entrar, ignora este mensaje: sin este código nadie puede entrar en tu cuenta.",
                brandOf(originClientId)));
    return id;
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public boolean verifyLoginCode(String id, String userId, String code) {
    if (id == null || userId == null || code == null || code.length() > 128) return false;
    var user = users.findByUserIdForUpdate(userId).orElse(null);
    return consume(lockedCredential(id), user, LOGIN, "login:", code);
  }

  private MailBrand brandOf(String clientId) {
    if (clientId == null) return MailBrand.DEFAULT;
    return clients.findById(clientId)
        .map(c -> MailBrand.of(c.getApp()))
        .orElse(MailBrand.DEFAULT);
  }

  /** Caller already holds the user's security lock and the lock transition transaction. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void locked(String clientId, String userId, String kind, Instant lockedUntil) {
    String email = policies.forClient(clientId).contactEmail();
    if (!mailbox(email)) return;
    var user = users.findById(userId).orElseThrow(IdentityMailService::unavailable);
    String id =
        digest(
            "lock", userId + "\n" + clientId + "\n" + kind + "\n" + lockedUntil.getEpochSecond());
    if (notifications.existsById(id)) return;
    var notification = metadata(id, LOCK, user, email, Instant.now().plusSeconds(3600));
    notification.setClientId(clientId);
    notifications.save(notification);
    enqueue(
        notification,
        email,
        "Usuario bloqueado (" + kind + ")",
        "<p>Se ha bloqueado el usuario <b>"
            + HtmlUtils.htmlEscape(userId)
            + "</b> en el cliente <b>"
            + HtmlUtils.htmlEscape(clientId)
            + "</b> por "
            + HtmlUtils.htmlEscape(kind)
            + ".</p>");
  }

  private IdentityNotification metadata(
      String id, String purpose, User user, String to, Instant exp) {
    var n = new IdentityNotification();
    n.setId(id);
    n.setPurpose(purpose);
    n.setUserId(user.getUserId());
    n.setRecipientDigest(digest("recipient", to));
    n.setSecurityEpoch(user.getSecurityEpoch());
    n.setEmailVersion(user.getEmailVersion());
    n.setExpiresAt(exp);
    return n;
  }

  private void enqueue(IdentityNotification n, String to, OneTimeCodeMail.Rendered mail) {
    enqueue(n, to, mail.subject(), mail.html(), mail.text());
  }

  private void enqueue(IdentityNotification n, String to, String subject, String html) {
    enqueue(n, to, subject, html, null);
  }

  private void enqueue(
      IdentityNotification n, String to, String subject, String html, String text) {
    outbox.enqueue(
        TYPE + ":" + n.getId(),
        TYPE,
        n.getId()
            + ":"
            + envelope.seal(
                json.writeValueAsString(new Payload(n.getId(), to, subject, html, text)),
                context(n.getId())),
        true);
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public boolean verifyMfa(String id, String userId, String code) {
    if (id == null || userId == null || code == null || code.length() > 128) return false;
    var user = users.findByUserIdForUpdate(userId).orElse(null);
    var n = lockedCredential(id);
    boolean accepted = consume(n, user, MFA, "otp:", code);
    if (accepted) user.setEmailFactorEnrolled(true);
    return accepted;
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public IdentityNotification createVerification(User user) {
    if (!user.isEnabled() || !mailbox(user.getEmail())) throw unavailable();
    String id = UUID.randomUUID().toString();
    String code = "%08d".formatted(RANDOM.nextInt(100_000_000));
    var n = metadata(id, EMAIL_VERIFY, user, user.getEmail(), Instant.now().plusSeconds(600));
    n.setCredentialDigest(digest("email-verify:" + id, code));
    notifications.save(n);
    enqueue(
        n,
        user.getEmail(),
        locale(user).english()
            ? OneTimeCodeMail.numericEnglish(
                "verification",
                code,
                "It expires ten minutes after your request.",
                "If you did not ask for it, ignore this message.",
                MailBrand.DEFAULT)
            : OneTimeCodeMail.numeric(
                "verificación",
                code,
                "Caduca en diez minutos desde tu solicitud.",
                "Si no lo solicitaste, ignora este mensaje."));
    return n;
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public boolean verifyEmail(User user, String id, String code) {
    if (id == null || code == null || id.length() > 64 || code.length() > 128) return false;
    return consume(lockedCredential(id), user, EMAIL_VERIFY, "email-verify:", code);
  }

  /** The request id deduplicates creation after a worker crash; expiry belongs to the request. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void createPasswordReset(User user, String id, Instant expiresAt) {
    if (!user.isEnabled()
        || !user.isEmailVerified()
        || !mailbox(user.getEmail())
        || expiresAt == null
        || !expiresAt.isAfter(Instant.now())
        || expiresAt.isAfter(Instant.now().plusSeconds(1800))) throw unavailable();
    byte[] random = new byte[32];
    RANDOM.nextBytes(random);
    String secret = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    var n = metadata(id, PASSWORD_RESET, user, user.getEmail(), expiresAt);
    n.setCredentialDigest(digest("password-reset:" + id, secret));
    notifications.save(n);
    String credential = id + "." + secret;
    // The fragment is never sent to the server or to proxies, so the secret stays out of access logs.
    String link = oidc.getIssuer() + "/recover.html#credential=" + credential;
    enqueue(n, user.getEmail(), OneTimeCodeMail.recovery(credential, link, expiresAt, locale(user)));
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public boolean verifyPasswordReset(User user, String id, String secret) {
    if (id == null || secret == null || id.length() > 64 || secret.length() > 128) return false;
    return consume(lockedCredential(id), user, PASSWORD_RESET, "password-reset:", secret);
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public void passwordChanged(User user) {
    var n =
        metadata(
            UUID.randomUUID().toString(),
            PASSWORD_CHANGED,
            user,
            user.getEmail(),
            Instant.now().plusSeconds(3600));
    notifications.save(n);
    if (locale(user).english())
      enqueue(
          n,
          user.getEmail(),
          "Password recovered",
          "<p>Your password has been reset. All your previous sessions and credentials have been"
              + " closed. Your MFA factors are kept.</p><p>If you do not recognise this, contact"
              + " the security team through a known channel and review your factors and recovery"
              + " data.</p>");
    else
      enqueue(
          n,
          user.getEmail(),
          "Contraseña recuperada",
          "<p>Se ha restablecido su contraseña. Se han cerrado todas sus sesiones y credenciales"
              + " anteriores. Sus factores MFA se mantienen.</p><p>Si no reconoce esta operación,"
              + " contacte con el equipo de seguridad mediante un canal conocido y revise sus"
              + " factores y datos de recuperación.</p>");
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public void factorEmailChanging(User user) {
    if (!user.isEmailVerified() || !mailbox(user.getEmail())) return;
    var n =
        metadata(
            UUID.randomUUID().toString(),
            FACTOR_EMAIL_CHANGED,
            user,
            user.getEmail(),
            Instant.now().plusSeconds(3600));
    notifications.save(n);
    if (locale(user).english())
      enqueue(
          n,
          user.getEmail(),
          "E-mail factor replaced",
          "<p>The e-mail address of your MFA factor has been replaced and your previous sessions"
              + " have been revoked. If you do not recognise this, contact security through a"
              + " known channel. This notice contains no credentials.</p>");
    else
      enqueue(
          n,
          user.getEmail(),
          "Reposición del factor por correo",
          "<p>Se ha sustituido el correo asociado a su factor MFA y se han revocado las sesiones"
              + " anteriores. Si no lo reconoce, contacte con seguridad por un canal conocido. Este"
              + " aviso no contiene credenciales.</p>");
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public void factorChanged(User user) {
    if (!user.isEmailVerified() || !mailbox(user.getEmail())) return;
    var n =
        metadata(
            UUID.randomUUID().toString(),
            FACTOR_CHANGED,
            user,
            user.getEmail(),
            Instant.now().plusSeconds(3600));
    notifications.save(n);
    if (locale(user).english())
      enqueue(
          n,
          user.getEmail(),
          "Recovery or MFA factor changed",
          "<p>An MFA credential or a set of recovery codes of your account has changed. If you do"
              + " not recognise this, contact security through a known channel. This notice"
              + " contains no codes or credentials.</p>");
    else
      enqueue(
          n,
          user.getEmail(),
          "Cambio de recuperación o factor MFA",
          "<p>Ha cambiado una credencial MFA o un lote de recuperación de su cuenta. Si no reconoce"
              + " esta operación, contacte con seguridad mediante un canal conocido. Este aviso no"
              + " contiene códigos ni credenciales.</p>");
  }

  /**
   * Tells someone with linked external accounts that they can no longer sign in with them (they
   * became an administrator) or can again (they stopped being one). Spanish and English.
   */
  @Transactional(propagation = Propagation.MANDATORY)
  public void privilegeChanged(User user, boolean nowPrivileged) {
    if (!user.isEmailVerified() || !mailbox(user.getEmail())) return;
    var n =
        metadata(
            UUID.randomUUID().toString(),
            PRIVILEGE_CHANGED,
            user,
            user.getEmail(),
            Instant.now().plusSeconds(3600));
    notifications.save(n);
    var lang = locale(user);
    String es =
        nowPrivileged
            ? "<p>Se te ha concedido un rol de administración. Por seguridad, las cuentas de"
                + " administración ya no pueden iniciar sesión con proveedores externos (por"
                + " ejemplo Google). Entra con tu contraseña y tu segundo factor. Si no lo"
                + " esperabas, contacta con seguridad por un canal conocido.</p>"
            : "<p>Ya no tienes un rol de administración, así que vuelves a poder iniciar sesión"
                + " con tus cuentas externas vinculadas. Si no lo esperabas, contacta con"
                + " seguridad por un canal conocido.</p>";
    String en =
        nowPrivileged
            ? "<p>You have been given an administration role. For security, administrator"
                + " accounts can no longer sign in with external providers (for example"
                + " Google). Sign in with your password and second factor. If you did not"
                + " expect this, contact security through a known channel.</p>"
            : "<p>You no longer have an administration role, so you can sign in again with"
                + " your linked external accounts. If you did not expect this, contact"
                + " security through a known channel.</p>";
    String esSubject =
        nowPrivileged
            ? "Cambio de acceso con cuentas externas"
            : "Recuperas el acceso con cuentas externas";
    String enSubject =
        nowPrivileged ? "Change to external sign-in" : "External sign-in restored";
    enqueue(n, user.getEmail(), subject(lang, esSubject, enSubject), body(lang, es, en));
  }

  private static String subject(MailLocale lang, String es, String en) {
    return lang.spanishPart() && lang.englishPart()
        ? es + " / " + en
        : lang.english() ? en : es;
  }

  private static String body(MailLocale lang, String es, String en) {
    return (lang.spanishPart() ? es : "") + (lang.englishPart() ? en : "");
  }

  /** Tells the owner that a browser or device not seen before has just completed a sign-in. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void newSignIn(User user, String clientName, String userAgent, Instant at) {
    if (!user.isEnabled() || !user.isEmailVerified() || !mailbox(user.getEmail())) return;
    var n =
        metadata(
            UUID.randomUUID().toString(),
            NEW_SIGN_IN,
            user,
            user.getEmail(),
            Instant.now().plusSeconds(3600));
    notifications.save(n);
    String agent =
        userAgent == null || userAgent.isBlank()
            ? "desconocido"
            : HtmlUtils.htmlEscape(userAgent.strip().substring(0, Math.min(120, userAgent.strip().length())));
    var lang = locale(user);
    String app = HtmlUtils.htmlEscape(clientName == null ? "—" : clientName);
    if (lang.english())
      enqueue(
          n,
          user.getEmail(),
          "New sign-in to your account",
          "<p>Your account has been signed in to from a browser or device we had not seen"
              + " before.</p><ul><li>Application: "
              + app
              + "</li><li>Date: "
              + lang.dateTime(at)
              + "</li><li>Browser: "
              + agent
              + "</li></ul><p>If it was you, there is nothing to do. If you do not recognise it,"
              + " change your password and close all your sessions from Profile → Sessions. This"
              + " notice contains no credentials.</p>");
    else
      enqueue(
          n,
          user.getEmail(),
          "Nuevo inicio de sesión en su cuenta",
          "<p>Se ha iniciado sesión en su cuenta desde un navegador o dispositivo que no habíamos"
              + " visto antes.</p><ul><li>Aplicación: "
              + app
              + "</li><li>Fecha: "
              + lang.dateTime(at)
              + "</li><li>Navegador: "
              + agent
              + "</li></ul><p>Si fue usted, no necesita hacer nada. Si no lo reconoce, cambie su"
              + " contraseña y cierre todas sus sesiones desde Perfil → Sesiones. Este aviso no"
              + " contiene credenciales.</p>");
  }

  /**
   * ASVS 6.3.5: the password was right but the second step failed. Someone may know the password;
   * the owner is told once per series of failures (the next one after a success or a lock).
   */
  @Transactional(propagation = Propagation.MANDATORY)
  public void secondFactorFailed(User user, String clientName, String userAgent, Instant at) {
    if (!user.isEnabled() || !user.isEmailVerified() || !mailbox(user.getEmail())) return;
    var n =
        metadata(
            UUID.randomUUID().toString(),
            SECOND_FACTOR_FAILED,
            user,
            user.getEmail(),
            Instant.now().plusSeconds(3600));
    notifications.save(n);
    String agent =
        userAgent == null || userAgent.isBlank()
            ? "—"
            : HtmlUtils.htmlEscape(userAgent.strip().substring(0, Math.min(120, userAgent.strip().length())));
    String app = HtmlUtils.htmlEscape(clientName == null ? "—" : clientName);
    var lang = locale(user);
    String when = lang.dateTime(at);
    enqueue(
        n,
        user.getEmail(),
        subject(lang, "Intento de acceso con su contraseña", "Sign-in attempt with your password"),
        body(
            lang,
            "<p>Alguien ha escrito correctamente su contraseña, pero no ha superado el segundo paso"
            + " de verificación.</p><ul><li>Aplicación: "
            + app
            + "</li><li>Fecha: "
            + when
            + "</li><li>Navegador: "
            + agent
            + "</li></ul><p>Si fue usted, no necesita hacer nada. Si no lo reconoce, cambie su"
            + " contraseña cuanto antes y cierre todas sus sesiones desde Perfil → Sesiones. Este"
            + " aviso no contiene credenciales.</p>",
            "<p>Someone entered your password correctly but did not pass the second"
            + " verification step.</p><ul><li>Application: "
            + app
            + "</li><li>Date: "
            + when
            + "</li><li>Browser: "
            + agent
            + "</li></ul><p>If it was you, there is nothing to do. If you do not recognise it,"
            + " change your password as soon as possible and close all your sessions from"
            + " Profile → Sessions. This notice contains no credentials.</p>"));
  }

  /**
   * ASVS 6.4.5: the password expires soon. One notice per password: the id derives from the user
   * and the moment the password was set, so later sign-ins add nothing.
   *
   * @return true when the notice was queued now
   */
  @Transactional(propagation = Propagation.MANDATORY)
  public boolean passwordExpiring(User user, String clientName, Instant expiresAt) {
    if (!user.isEnabled() || !user.isEmailVerified() || !mailbox(user.getEmail())) return false;
    String id =
        UUID.nameUUIDFromBytes(
                ("password-expiring:" + user.getUserId() + ":" + user.getPasswordChangedAt().toEpochMilli())
                    .getBytes(StandardCharsets.UTF_8))
            .toString();
    if (notifications.existsById(id)) return false;
    var n = metadata(id, PASSWORD_EXPIRING, user, user.getEmail(), expiresAt);
    notifications.saveAndFlush(n);
    String app = HtmlUtils.htmlEscape(clientName == null ? "—" : clientName);
    var lang = locale(user);
    String day = lang.date(expiresAt);
    enqueue(
        n,
        user.getEmail(),
        subject(lang, "Su contraseña caduca pronto", "Your password expires soon"),
        body(
            lang,
            "<p>Su contraseña caduca el "
            + day
            + " según la política de la aplicación "
            + app
            + ". Puede cambiarla ahora desde Perfil → Contraseña; si no lo hace, se le pedirá una"
            + " nueva la próxima vez que inicie sesión después de esa fecha. Este aviso no contiene"
            + " enlaces ni credenciales.</p>",
            "<p>Your password expires on "
            + day
            + " under the policy of the application "
            + app
            + ". You can change it now from Profile → Password; otherwise you will be asked for a"
            + " new one the next time you sign in after that date. This notice contains no links or"
            + " credentials.</p>"));
    return true;
  }

  /** A preliminary read may precede the user lock; a locking query alone retains managed values. */
  private IdentityNotification lockedCredential(String id) {
    var notification = notifications.findForUpdate(id).orElse(null);
    if (notification != null)
      entityManager.refresh(notification, jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
    return notification;
  }

  private boolean consume(
      IdentityNotification n, User user, String purpose, String domain, String code) {
    if (n == null
        || user == null
        || !purpose.equals(n.getPurpose())
        || !user.getUserId().equals(n.getUserId())
        || !eligible(n, user)) return false;
    n.setAttempts(n.getAttempts() + 1);
    if (MessageDigest.isEqual(
        n.getCredentialDigest().getBytes(StandardCharsets.US_ASCII),
        digest(domain + n.getId(), code).getBytes(StandardCharsets.US_ASCII))) {
      n.setConsumedAt(Instant.now());
      return true;
    }
    if (n.getAttempts() >= 5) n.setCancelledAt(Instant.now());
    return false;
  }

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void cancel(String id) {
    if (id == null) return;
    notifications
        .findForUpdate(id)
        .ifPresent(
            n -> {
              if (n.getCancelledAt() == null && n.getConsumedAt() == null)
                n.setCancelledAt(Instant.now());
            });
  }

  private boolean eligible(IdentityNotification n, User user) {
    if (n.getConsumedAt() != null
        || n.getCancelledAt() != null
        || !n.getExpiresAt().isAfter(Instant.now())
        || user == null) return false;
    if (MFA.equals(n.getPurpose())
        || LOGIN.equals(n.getPurpose())
        || EMAIL_VERIFY.equals(n.getPurpose())
        || PASSWORD_RESET.equals(n.getPurpose()))
      return n.getCredentialDigest() != null
          && n.getAttempts() < 5
          && user.isEnabled()
          && (!LOGIN.equals(n.getPurpose()) || user.isEmailVerified())
          && (!PASSWORD_RESET.equals(n.getPurpose())
              || (recoverySettings.isEnabled() && user.isEmailVerified()))
          && n.getSecurityEpoch() == user.getSecurityEpoch()
          && Objects.equals(n.getEmailVersion(), user.getEmailVersion())
          && Objects.equals(n.getRecipientDigest(), digest("recipient", user.getEmail()));
    if (FACTOR_EMAIL_CHANGED.equals(n.getPurpose())) return user.isEnabled();
    if (PASSWORD_CHANGED.equals(n.getPurpose())
        || FACTOR_CHANGED.equals(n.getPurpose())
        || PRIVILEGE_CHANGED.equals(n.getPurpose())
        || NEW_SIGN_IN.equals(n.getPurpose())
        || SECOND_FACTOR_FAILED.equals(n.getPurpose())
        || PASSWORD_EXPIRING.equals(n.getPurpose()))
      return user.isEnabled()
          && user.isEmailVerified()
          && Objects.equals(n.getEmailVersion(), user.getEmailVersion())
          && Objects.equals(n.getRecipientDigest(), digest("recipient", user.getEmail()));
    return LOCK.equals(n.getPurpose())
        && n.getClientId() != null
        && clients.existsById(n.getClientId())
        && Objects.equals(
            n.getRecipientDigest(),
            digest("recipient", policies.forClient(n.getClientId()).contactEmail()));
  }

  @Override
  @Transactional(propagation = Propagation.NEVER)
  public OutboxStore.Result deliver(OutboxStore.Delivery delivery) {
    // The outbox row id is random; bind the envelope to its stable notification event key instead.
    var eventId = notificationId(delivery.payload());
    if (eventId == null || !Objects.equals(delivery.eventKey(), TYPE + ":" + eventId[0]))
      return OutboxStore.Result.dead("MAIL_ENVELOPE_INVALID");
    Payload payload;
    try {
      payload = json.readValue(envelope.open(eventId[1], context(eventId[0])), Payload.class);
      if (!Objects.equals(payload.id(), eventId[0]) || !mailbox(payload.to()))
        return OutboxStore.Result.dead("MAIL_ENVELOPE_INVALID");
    } catch (RuntimeException ex) {
      return OutboxStore.Result.dead("MAIL_ENVELOPE_INVALID");
    }
    var n = notifications.findById(payload.id()).orElse(null);
    if (n == null || !eligible(n, users.findById(n.getUserId()).orElse(null)))
      return OutboxStore.Result.suppressed("MAIL_NO_LONGER_VALID");
    return payload.text() == null
        ? transport.send(n.getId(), payload.to(), payload.subject(), payload.html())
        : transport.send(n.getId(), payload.to(), payload.subject(), payload.html(), payload.text());
  }

  // Only the non-secret notification id is outside authenticated ciphertext.
  private String[] notificationId(String value) {
    if (value == null) return null;
    int split = value.indexOf(':');
    if (split < 1) return null;
    String id = value.substring(0, split);
    return id.matches("[0-9a-f-]{36}|[0-9a-f]{64}")
        ? new String[] {id, value.substring(split + 1)}
        : null;
  }

  private static String context(String id) {
    return "auth-server/identity-mail/v1/" + id;
  }

  private String digest(String purpose, String value) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(digestKey);
      return HexFormat.of()
          .formatHex(
              mac.doFinal(
                  ("identity-mail/v1/" + purpose + "\n" + value).getBytes(StandardCharsets.UTF_8)));
    } catch (GeneralSecurityException ex) {
      throw new IllegalStateException("Notification digest unavailable");
    }
  }

  public static boolean mailbox(String value) {
    if (value == null
        || value.length() > 254
        || value.indexOf('\r') >= 0
        || value.indexOf('\n') >= 0) return false;
    try {
      var addresses = InternetAddress.parse(value, true);
      if (addresses.length != 1 || addresses[0].isGroup() || addresses[0].getPersonal() != null)
        return false;
      addresses[0].validate();
      return value.equals(addresses[0].getAddress());
    } catch (jakarta.mail.internet.AddressException ex) {
      return false;
    }
  }

  private static ResponseStatusException unavailable() {
    return new ResponseStatusException(HttpStatus.CONFLICT, "Se requiere un correo vigente");
  }
}
