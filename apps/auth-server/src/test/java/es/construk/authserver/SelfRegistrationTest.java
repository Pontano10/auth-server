package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.service.*;
import es.construk.sendmail.EmailRequest;
import es.construk.sendmail.EmailResult;
import es.construk.sendmail.body.AlternativeBody;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MvcResult;

/** P2.13: registro abierto por aplicación (docs/plan/REGISTRO_ABIERTO.md). */
class SelfRegistrationTest extends SecurityFlowTestSupport {
  @MockitoBean PrivilegedStepUp stepUp;

  @Autowired AdminSelfRegistrationService admin;
  @Autowired SelfRegistrationService registration;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired OutboxEventRepository events;
  @Autowired AccountDataService accountData;

  Fixture f;
  String appCode;
  String roleName = "customer";

  @BeforeEach
  void setUp() throws Exception {
    events.deleteAll();
    jdbc.update("delete from oidc_registration_request");
    reset(mail);
    when(mail.send(any())).thenReturn(EmailResult.success(250, "fixture", "accepted"));
    f = fixture(true);
    appCode = f.client().getApp().getCode();
    Role role = new Role();
    role.setApp(f.client().getApp());
    role.setName(roleName);
    roles.save(role);
  }

  private String ip() {
    return "ip-" + UUID.randomUUID();
  }

  private List<EmailRequest> sent() {
    var captor = org.mockito.ArgumentCaptor.forClass(EmailRequest.class);
    verify(mail, atLeast(0)).send(captor.capture());
    return captor.getAllValues();
  }

  private static String html(EmailRequest r) {
    return ((AlternativeBody) r.getBody()).getHtml();
  }

  private void enable() {
    admin.configure(appCode, true, roleName, null, null);
  }

  /** Delivers the queued intents and returns the confirmation credential, if a link was sent. */
  private String linkFor(String email) {
    dispatcher.dispatch();
    for (var r : sent()) {
      if (!r.getTo().contains(email)) continue;
      var m = Pattern.compile("register\\.html#([0-9a-f-]{36}\\.[A-Za-z0-9_-]{43})").matcher(html(r));
      if (m.find()) return m.group(1);
    }
    return null;
  }

  // --- apagado por defecto -------------------------------------------------------------------

  @Test
  void isOffByDefaultAndQueuesNothing() {
    var r = registration.request(appCode, "nobody@example.test", null, ip());
    assertEquals(SelfRegistrationService.Status.DISABLED, r.status());
    assertEquals(0, events.count());
    admin.configure(appCode, false, null, null, null);
    assertEquals(SelfRegistrationService.Status.DISABLED, registration.request(appCode, "n@example.test", null, ip()).status());
  }

  @Test
  void enablingNeedsADefaultRoleOfThatAppAndTermsMustBeHttps() {
    assertEquals(400, status(() -> admin.configure(appCode, true, null, null, null)));
    assertEquals(400, status(() -> admin.configure(appCode, true, "nope", null, null)));
    assertEquals(400, status(() -> admin.configure(appCode, true, roleName, "v1", "http://t.example/terms")));
    assertEquals(400, status(() -> admin.configure(appCode, true, roleName, null, "https://t.example/terms")));
    assertEquals(404, status(() -> admin.configure("GLOBAL", true, roleName, null, null)));
    assertTrue(admin.configure(appCode, true, roleName, "v1", "https://t.example/terms").enabled());
  }

  private List<java.util.Map<String, Object>> rolesOf(String userId) {
    return jdbc.queryForList(
        "select r.name as name, a.code as code from oidc_user_role ur"
            + " join oidc_role r on r.id = ur.role_id join oidc_app a on a.id = r.app_id"
            + " where ur.user_id = ?",
        userId);
  }

  private static int status(Runnable r) {
    return assertThrows(org.springframework.web.server.ResponseStatusException.class, r::run)
        .getStatusCode()
        .value();
  }

  // --- anti-enumeración ----------------------------------------------------------------------

  @Test
  void answersTheSameForAnExistingAndANewAddressAndOnlySendsLinksToNewOnes() throws Exception {
    enable();
    String existing = "taken-" + UUID.randomUUID() + "@example.test";
    User u = f.user();
    u.setEmail(existing);
    users.save(u);
    String fresh = "fresh-" + UUID.randomUUID() + "@example.test";

    var session = new MockHttpSession();
    String tx = transactionId(beginLogin(f, session));
    MvcResult a = register(session, tx, existing, null, null);
    MvcResult b = register(session, tx, fresh, null, null);
    assertEquals(202, a.getResponse().getStatus());
    assertEquals(a.getResponse().getStatus(), b.getResponse().getStatus());
    assertEquals(a.getResponse().getContentAsString(), b.getResponse().getContentAsString());
    assertEquals(a.getResponse().getContentType(), b.getResponse().getContentType());

    assertNull(linkFor(existing), "una cuenta existente nunca recibe un enlace de alta");
    assertNotNull(linkFor(fresh));
    // El correo existente recibe el aviso, en español e inglés, sin crear solicitud.
    var notice = sent().stream().filter(r -> r.getTo().contains(existing)).findFirst().orElseThrow();
    assertTrue(notice.getSubject().contains("Ya tienes cuenta") && notice.getSubject().contains("already have"));
    assertEquals(1, jdbc.queryForObject("select count(*) from oidc_registration_request", Integer.class));
    assertEquals(0, users.findAll().stream().filter(x -> fresh.equals(x.getEmail())).count());
  }

  /** ASVS 6.3.8: the request takes the same time whether or not the address has an account. */
  @Test
  void anExistingAndANewAddressTakeTheSameTimeToRequest() throws Exception {
    enable();
    String existing = "timed-" + UUID.randomUUID() + "@example.test";
    User u = f.user();
    u.setEmail(existing);
    users.save(u);
    var session = new MockHttpSession();
    String tx = transactionId(beginLogin(f, session));
    var timesExisting = new java.util.ArrayList<Long>();
    var timesNew = new java.util.ArrayList<Long>();
    for (int i = 0; i < 24; i++) {
      String fresh = "new-" + UUID.randomUUID() + "@example.test";
      for (String email : i % 2 == 0 ? List.of(existing, fresh) : List.of(fresh, existing)) {
        isolateRequestLimits();
        long start = System.nanoTime();
        assertEquals(202, register(session, tx, email, null, null).getResponse().getStatus());
        long took = System.nanoTime() - start;
        if (i >= 4) (email.equals(existing) ? timesExisting : timesNew).add(took);
      }
    }
    timesExisting.sort(null);
    timesNew.sort(null);
    long a = timesExisting.get(timesExisting.size() / 2), b = timesNew.get(timesNew.size() / 2);
    System.out.printf("ASVS 6.3.8 registration request median: existing %.2f ms, new %.2f ms%n", a / 1e6, b / 1e6);
    assertTrue(Math.abs(a - b) < Math.max(15_000_000L, Math.min(a, b)), "existing " + a + " ns, new " + b + " ns");
    verify(mail, never()).send(any());
  }

  @Test
  void aBadAddressIsRejectedLocallyAndTheHoneypotGetsTheSameAnswerButSendsNothing() throws Exception {
    enable();
    var session = new MockHttpSession();
    String tx = transactionId(beginLogin(f, session));
    assertEquals(422, register(session, tx, "not-an-email", null, null).getResponse().getStatus());
    var bot = register(session, tx, "bot-" + UUID.randomUUID() + "@example.test", null, "http://spam");
    assertEquals(202, bot.getResponse().getStatus());
    dispatcher.dispatch();
    verify(mail, never()).send(any());
  }

  @Test
  void withoutALoginTransactionTheAnswerIsNotFoundWhetherOrNotItIsEnabled() throws Exception {
    enable();
    var response =
        mvc.perform(
                post("/auth-server/register/request")
                    .contextPath("/auth-server")
                    .servletPath("/register/request")
                    .with(csrf())
                    .contentType("application/x-www-form-urlencoded")
                    .param("email", "x@example.test"))
            .andReturn()
            .getResponse();
    assertEquals(404, response.getStatus());
    assertEquals(
        404,
        mvc.perform(get("/auth-server/register/options").contextPath("/auth-server").servletPath("/register/options"))
            .andReturn()
            .getResponse()
            .getStatus());
  }

  // --- confirmación --------------------------------------------------------------------------

  @Test
  void theLinkCreatesAVerifiedAccountWithTheDefaultRoleOnlyOnceAndNeverFromAGet() throws Exception {
    enable();
    String email = "new-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String credential = linkFor(email);
    assertNotNull(credential);

    // La página que abre el enlace no consume nada (los escáneres de correo precargan enlaces).
    mvc.perform(get("/auth-server/register.html").contextPath("/auth-server").servletPath("/register.html"))
        .andReturn();
    assertEquals(
        SelfRegistrationService.Outcome.USERNAME,
        registration.confirm(credential, "a b", "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
    assertEquals(
        SelfRegistrationService.Outcome.PASSWORD,
        registration.confirm(credential, "new" + UUID.randomUUID().toString().substring(0, 8), "x", "x"));
    String username = "new" + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(
        SelfRegistrationService.Outcome.CREATED,
        registration.confirm(credential, username, "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));

    var user = users.findByUsername(username).orElseThrow();
    assertTrue(user.isEmailVerified());
    assertEquals(email, user.getEmail());
    var links = rolesOf(user.getUserId());
    assertEquals(1, links.size());
    assertEquals(roleName, links.getFirst().get("name"));
    assertEquals(appCode, links.getFirst().get("code"), "solo el rol de la aplicación de origen");
    assertNull(jdbc.queryForObject("select email_sealed from oidc_registration_request", String.class));

    assertEquals(
        SelfRegistrationService.Outcome.INVALID,
        registration.confirm(credential, username + "2", "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"),
        "un solo uso");
  }

  @Test
  void aWrongSecretIsIndistinguishableAndFiveGuessesInvalidateTheRequest() {
    enable();
    String email = "guess-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String credential = linkFor(email);
    String id = credential.substring(0, 37);
    String wrong = id + "A".repeat(43);
    for (int i = 0; i < 5; i++)
      assertEquals(SelfRegistrationService.Outcome.INVALID, registration.confirm(wrong, "gu" + i + "ess", "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
    assertEquals(
        SelfRegistrationService.Outcome.INVALID,
        registration.confirm(credential, "guess" + UUID.randomUUID().toString().substring(0, 6), "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"),
        "tras cinco intentos erróneos el enlace bueno tampoco sirve");
    assertEquals(SelfRegistrationService.Outcome.INVALID, registration.confirm("garbage", "u", "p", "p"));
  }

  @Test
  void anExpiredOrReplacedLinkIsRejected() {
    enable();
    String email = "old-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String first = linkFor(email);
    jdbc.update("update oidc_registration_request set expires_at = ?", java.sql.Timestamp.from(Instant.now().minusSeconds(5)));
    assertEquals(
        SelfRegistrationService.Outcome.INVALID,
        registration.confirm(first, "old" + UUID.randomUUID().toString().substring(0, 8), "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
  }

  @Test
  void expiredUnconsumedRequestsArePurgedButConsumedOnesKeepTheTermsEvidence() {
    admin.configure(appCode, true, roleName, "v1", null);
    String email = "purge-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, "v1", ip());
    String credential = linkFor(email);
    String done = "done" + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(SelfRegistrationService.Outcome.CREATED, registration.confirm(credential, done, "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
    String other = "other-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, other, "v1", ip());
    assertNotNull(linkFor(other));
    jdbc.update("update oidc_registration_request set expires_at = ?", java.sql.Timestamp.from(Instant.now().minusSeconds(3 * 86400)));
    // The purge runs in RetentionService (batched), never on the public request path.
    registration.request(appCode, "trigger-" + UUID.randomUUID() + "@example.test", "v1", ip());
    assertEquals(2, jdbc.queryForObject("select count(*) from oidc_registration_request", Integer.class));
    // The same statement RetentionService runs in batches (RetentionServiceTest runs the service).
    jdbc.update(
        "DELETE FROM oidc_registration_request WHERE id IN (SELECT id FROM oidc_registration_request"
            + " WHERE consumed_at IS NULL AND expires_at < ? ORDER BY expires_at LIMIT ?)",
        java.sql.Timestamp.from(Instant.now().minusSeconds(86400)),
        500);
    assertEquals(1, jdbc.queryForObject("select count(*) from oidc_registration_request", Integer.class));
    assertEquals("v1", jdbc.queryForObject("select terms_version from oidc_registration_request", String.class));
  }

  @Test
  void anAddressWithOtherCapitalsIsTheSameAccountAndGetsTheNoticeNotALink() {
    enable();
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    User u = f.user();
    u.setEmail("Ana-" + suffix + "@Empresa.Example");
    users.save(u);
    String lower = ("ana-" + suffix + "@empresa.example");
    registration.request(appCode, lower, null, ip());
    assertNull(linkFor(lower), "same mailbox, other capitals: no second account");
    assertTrue(
        sent().stream().anyMatch(r -> r.getTo().contains(lower) && r.getSubject().contains("Ya tienes cuenta")));
  }

  @Test
  void aRetriedNoticeIsNotSuppressedByItsOwnLimits() {
    enable();
    String existing = "retry-" + UUID.randomUUID() + "@example.test";
    User u = f.user();
    u.setEmail(existing);
    users.save(u);
    when(mail.send(any()))
        .thenReturn(EmailResult.failure("network lost"))
        .thenReturn(EmailResult.success(250, "fixture", "accepted"));
    registration.request(appCode, existing, null, ip());
    dispatcher.dispatch();
    // The outbox retries; the retry must reach SMTP instead of being charged the limits again.
    jdbc.update(
        "update identity_outbox set available_at = ?, lease_until = null",
        java.sql.Timestamp.from(Instant.now().minusSeconds(1)));
    dispatcher.dispatch();
    verify(mail, times(2)).send(any());
  }

  @Test
  void aRetriedLinkMailCarriesTheSameWorkingLink() {
    enable();
    String email = "again-" + UUID.randomUUID() + "@example.test";
    when(mail.send(any()))
        .thenReturn(EmailResult.failure("timeout after DATA"))
        .thenReturn(EmailResult.success(250, "fixture", "accepted"));
    registration.request(appCode, email, null, ip());
    dispatcher.dispatch();
    jdbc.update(
        "update identity_outbox set available_at = ?, lease_until = null",
        java.sql.Timestamp.from(Instant.now().minusSeconds(1)));
    dispatcher.dispatch();
    var links = new java.util.LinkedHashSet<String>();
    for (var r : sent()) {
      var m = Pattern.compile("register\\.html#([0-9a-f-]{36}\\.[A-Za-z0-9_-]{43})").matcher(html(r));
      if (m.find()) links.add(m.group(1));
    }
    assertEquals(1, links.size(), "both attempts mail the same link: " + links);
    assertEquals(
        SelfRegistrationService.Outcome.CREATED,
        registration.confirm(
            links.iterator().next(),
            "r" + UUID.randomUUID().toString().substring(0, 8),
            "Str0ng!Passw0rd#2026",
            "Str0ng!Passw0rd#2026"));
  }

  @Test
  void aRetryNeverRevivesARevokedRequestNorResetsItsAttempts() {
    enable();
    String email = "revoked-" + UUID.randomUUID() + "@example.test";
    when(mail.send(any())).thenReturn(EmailResult.failure("timeout after DATA"));
    String id = registration.request(appCode, email, null, ip()).requestId();
    dispatcher.dispatch();
    int mailed = sent().size();
    jdbc.update("update oidc_registration_request set attempts = 3, revoked_at = ? where id = ?",
        java.sql.Timestamp.from(Instant.now()), id);
    jdbc.update(
        "update identity_outbox set available_at = ?, lease_until = null",
        java.sql.Timestamp.from(Instant.now().minusSeconds(1)));
    dispatcher.dispatch();
    assertEquals(mailed, sent().size(), "no new link for a revoked request");
    assertEquals(3, jdbc.queryForObject(
        "select attempts from oidc_registration_request where id = ?", Integer.class, id));
    assertNotNull(jdbc.queryForObject(
        "select revoked_at from oidc_registration_request where id = ?", java.sql.Timestamp.class, id));
  }

  @Test
  void refusedUsernamesSpendTheAttemptsOfTheLink() {
    enable();
    String email = "names-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String credential = linkFor(email);
    String taken = f.user().getUsername();
    for (int i = 0; i < SelfRegistrationService.MAX_BAD_SECRETS; i++)
      assertEquals(
          SelfRegistrationService.Outcome.USERNAME,
          registration.confirm(credential, taken, "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
    assertEquals(
        SelfRegistrationService.Outcome.INVALID,
        registration.confirm(credential, "free" + UUID.randomUUID().toString().substring(0, 8), "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"),
        "after the budget the link is spent: names cannot be probed without limit");
  }

  @Test
  void erasingTheAccountDeletesItsRegistrationEvidence() {
    enable();
    String email = "erase-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String name = "erase" + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(
        SelfRegistrationService.Outcome.CREATED,
        registration.confirm(linkFor(email), name, "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
    String userId = users.findByUsername(name).orElseThrow().getUserId();
    accountData.erase(userId);
    assertEquals(
        0,
        jdbc.queryForObject(
            "select count(*) from oidc_registration_request where user_id = ?", Integer.class, userId));
  }

  @Test
  void aLinkOfOneAppNeverGrantsARoleInAnother() {
    enable();
    String email = "cross-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String credential = linkFor(email);
    // Otra aplicación con registro abierto y su propio rol: no cambia a qué app pertenece la solicitud.
    App other = new App();
    other.setCode("OTHER-" + UUID.randomUUID().toString().substring(0, 8));
    other.setName("Other");
    other = apps.save(other);
    Role r = new Role();
    r.setApp(other);
    r.setName(roleName);
    roles.save(r);
    admin.configure(other.getCode(), true, roleName, null, null);
    String username = "cross" + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(
        SelfRegistrationService.Outcome.CREATED,
        registration.confirm(credential, username, "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
    var user = users.findByUsername(username).orElseThrow();
    var granted = rolesOf(user.getUserId());
    assertEquals(1, granted.size());
    assertEquals(appCode, granted.getFirst().get("code"));
  }

  @Test
  void disablingBeforeConfirmationBlocksTheAccountCreation() {
    enable();
    String email = "late-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String credential = linkFor(email);
    admin.configure(appCode, false, roleName, null, null);
    assertEquals(
        SelfRegistrationService.Outcome.INVALID,
        registration.confirm(credential, "late" + UUID.randomUUID().toString().substring(0, 8), "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026"));
  }

  // --- límites y términos --------------------------------------------------------------------

  @Test
  void termsAreRequiredWithTheCurrentVersionAndAreStored() {
    admin.configure(appCode, true, roleName, "2026-11", "https://t.example/terms");
    assertEquals(SelfRegistrationService.Status.TERMS, registration.request(appCode, "t@example.test", null, ip()).status());
    assertEquals(SelfRegistrationService.Status.TERMS, registration.request(appCode, "t@example.test", "old", ip()).status());
    String email = "terms-" + UUID.randomUUID() + "@example.test";
    assertEquals(SelfRegistrationService.Status.ACCEPTED, registration.request(appCode, email, "2026-11", ip()).status());
    assertNotNull(linkFor(email));
    assertEquals("2026-11", jdbc.queryForObject("select terms_version from oidc_registration_request", String.class));
    assertNotNull(jdbc.queryForObject("select terms_accepted_at from oidc_registration_request", java.sql.Timestamp.class));
  }

  @Test
  void limitsPerIpAnswer429WithRetryAfterAndPerAddressStaySilent() throws Exception {
    enable();
    String ip = ip();
    for (int i = 0; i < SelfRegistrationService.IP_PER_HOUR; i++)
      assertEquals(
          SelfRegistrationService.Status.ACCEPTED,
          registration.request(appCode, "ip" + i + "-" + UUID.randomUUID() + "@example.test", null, ip).status());
    var limited = registration.request(appCode, "late@example.test", null, ip);
    assertEquals(SelfRegistrationService.Status.LIMITED, limited.status());
    assertTrue(limited.retryAfterSeconds() > 0);

    // Por dirección: la segunda petición seguida no recibe nada y la respuesta pública es la misma.
    String same = "same-" + UUID.randomUUID() + "@example.test";
    assertEquals(SelfRegistrationService.Status.ACCEPTED, registration.request(appCode, same, null, ip()).status());
    assertEquals(SelfRegistrationService.Status.ACCEPTED, registration.request(appCode, same, null, ip()).status());
    dispatcher.dispatch();
    long toSame = sent().stream().filter(r -> r.getTo().contains(same)).count();
    assertEquals(1, toSame, "el segundo se descarta sin delatar nada");
  }

  @Test
  void anApplicationWideFloodTripsTheCircuitBreaker() {
    enable();
    for (int i = 0; i < SelfRegistrationService.APP_PER_HOUR; i++)
      assertEquals(
          SelfRegistrationService.Status.ACCEPTED,
          registration.request(appCode, "f" + i + "@example.test", null, ip()).status());
    assertEquals(SelfRegistrationService.Status.LIMITED, registration.request(appCode, "more@example.test", null, ip()).status());
    assertTrue(jdbc.queryForObject("select count(*) from audit_log where action = 'REGISTRATION_FLOOD'", Integer.class) > 0);
  }

  // --- bordes HTTP y de entrega (hito de estabilización) --------------------------------------

  private int options(MockHttpSession session, String tx) throws Exception {
    return mvc.perform(
            get("/auth-server/register/options")
                .contextPath("/auth-server")
                .servletPath("/register/options")
                .session(session)
                .param("transaction_id", tx))
        .andReturn()
        .getResponse()
        .getStatus();
  }

  private MvcResult confirmHttp(String credential, String username, String pwd, String confirm, String ip)
      throws Exception {
    return mvc.perform(
            post("/auth-server/register/confirm")
                .contextPath("/auth-server")
                .servletPath("/register/confirm")
                .with(csrf())
                .with(r -> {
                  r.setRemoteAddr(ip);
                  return r;
                })
                .contentType("application/x-www-form-urlencoded")
                .param("credential", credential)
                .param("username", username)
                .param("newPwd", pwd)
                .param("confirmPwd", confirm))
        .andReturn();
  }

  @Test
  void theHttpAnswersCoverEveryOutcomeOfARequest() throws Exception {
    var session = new MockHttpSession();
    String tx = transactionId(beginLogin(f, session));
    assertEquals(404, options(session, tx), "off by default");
    assertEquals(404, register(session, tx, "a@example.test", null, null).getResponse().getStatus());
    admin.configure(appCode, true, roleName, "v1", "https://t.example/terms");
    assertEquals(200, options(session, tx));
    var terms = register(session, tx, "t-" + UUID.randomUUID() + "@example.test", null, null);
    assertEquals(422, terms.getResponse().getStatus());
    assertTrue(terms.getResponse().getContentAsString().contains("terms"));
    var ok = register(session, tx, "ok-" + UUID.randomUUID() + "@example.test", "v1", null);
    assertEquals(202, ok.getResponse().getStatus());
    // A query string on the POST never reaches the service (secrets do not travel in URLs).
    var query =
        mvc.perform(
                post("/auth-server/register/request?x=1")
                    .contextPath("/auth-server")
                    .servletPath("/register/request")
                    .session(session)
                    .with(csrf())
                    .contentType("application/x-www-form-urlencoded")
                    .param("transaction_id", tx)
                    .param("email", "q@example.test"))
            .andReturn();
    assertEquals(404, query.getResponse().getStatus());
  }

  @Test
  void theHttpAnswersCoverEveryOutcomeOfAConfirmation() throws Exception {
    enable();
    String email = "http-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String credential = linkFor(email);
    String ip = ip();
    assertTrue(confirmHttp(credential, "a b", "x", "x", ip).getResponse().getContentAsString().contains("username"));
    var pwd = confirmHttp(credential, "h" + UUID.randomUUID().toString().substring(0, 8), "Str0ng!Passw0rd#2026", "other", ip);
    assertEquals(422, pwd.getResponse().getStatus());
    assertTrue(pwd.getResponse().getContentAsString().contains("password"));
    var created = confirmHttp(credential, "h" + UUID.randomUUID().toString().substring(0, 8), "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026", ip);
    assertEquals(200, created.getResponse().getStatus());
    var used = confirmHttp(credential, "h" + UUID.randomUUID().toString().substring(0, 8), "Str0ng!Passw0rd#2026", "Str0ng!Passw0rd#2026", ip);
    assertTrue(used.getResponse().getContentAsString().contains("credential"));
    // The per-address budget answers 429 with Retry-After.
    String busy = ip();
    MvcResult last = null;
    for (int i = 0; i <= SelfRegistrationService.CONFIRM_IP_PER_HOUR; i++)
      last = confirmHttp("garbage", "u", "p", "p", busy);
    assertEquals(429, last.getResponse().getStatus());
    assertNotNull(last.getResponse().getHeader("Retry-After"));
  }

  @Test
  void passwordsAreCheckedForLengthMatchAndStrength() {
    enable();
    String email = "pw-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    String credential = linkFor(email);
    String name = "pw" + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(SelfRegistrationService.Outcome.PASSWORD, registration.confirm(credential, name, null, null));
    String huge = "Aa1!".repeat(65);
    assertEquals(SelfRegistrationService.Outcome.PASSWORD, registration.confirm(credential, name, huge, huge));
    assertEquals(SelfRegistrationService.Outcome.PASSWORD, registration.confirm(credential, name, "short", "short"));
    assertEquals(SelfRegistrationService.Outcome.USERNAME, registration.confirm(credential, null, "x", "x"));
    assertEquals(SelfRegistrationService.Outcome.INVALID, registration.confirm(null, name, "x", "x"));
  }

  @Test
  void malformedOrOrphanIntentsAreDiscardedWithoutMail() {
    enable();
    assertFalse(registration.deliver(new OutboxStore.Delivery("1", SelfRegistrationService.TYPE, "x", "l", 1, null)).success());
    assertFalse(registration.deliver(new OutboxStore.Delivery("1", SelfRegistrationService.TYPE, "x", "l", 1, "bad-key")).success());
    String key = SelfRegistrationService.TYPE + ":" + UUID.randomUUID();
    var garbage = registration.deliver(new OutboxStore.Delivery("1", SelfRegistrationService.TYPE, "not-sealed", "l", 1, key));
    assertFalse(garbage.success());
    assertFalse(garbage.retryable());
    // An intent queued while enabled is suppressed if the app turned it off before delivery.
    registration.request(appCode, "off-" + UUID.randomUUID() + "@example.test", null, ip());
    admin.configure(appCode, false, roleName, null, null);
    dispatcher.dispatch();
    verify(mail, never()).send(any());
  }

  @Test
  void aPermanentMailFailureRevokesTheRequest() {
    enable();
    when(mail.send(any())).thenReturn(EmailResult.failure(550, "rejected"));
    String email = "perm-" + UUID.randomUUID() + "@example.test";
    registration.request(appCode, email, null, ip());
    dispatcher.dispatch();
    assertNotNull(
        jdbc.queryForObject("select revoked_at from oidc_registration_request", java.sql.Timestamp.class));
  }

  private MvcResult register(MockHttpSession session, String tx, String email, String terms, String website)
      throws Exception {
    var req =
        post("/auth-server/register/request")
            .contextPath("/auth-server")
            .servletPath("/register/request")
            .session(session)
            .with(csrf())
            .contentType("application/x-www-form-urlencoded")
            .param("transaction_id", tx)
            .param("email", email);
    if (terms != null) req = req.param("terms", terms);
    if (website != null) req = req.param("website", website);
    return mvc.perform(req).andReturn();
  }

  // --- P2.19: volver autenticado en el mismo navegador (DA-13) ---------------------------------

  private MvcResult confirmIn(MockHttpSession session, String credential, String username) throws Exception {
    var req =
        post("/auth-server/register/confirm")
            .contextPath("/auth-server")
            .servletPath("/register/confirm")
            .with(csrf())
            .with(r -> {
              r.setRemoteAddr(ip());
              return r;
            })
            .contentType("application/x-www-form-urlencoded")
            .param("credential", credential)
            .param("username", username)
            .param("newPwd", "Str0ng!Passw0rd#2026")
            .param("confirmPwd", "Str0ng!Passw0rd#2026");
    if (session != null) req = req.session(session);
    return mvc.perform(req).andReturn();
  }

  private static String signedInUser(MockHttpSession session) {
    var context =
        (org.springframework.security.core.context.SecurityContext)
            session.getAttribute("SPRING_SECURITY_CONTEXT");
    if (context == null || context.getAuthentication() == null) return null;
    return context.getAuthentication().getPrincipal()
            instanceof es.construk.authserver.config.SecurityUser user
        ? user.getUsername()
        : null;
  }

  @Test
  void theSameBrowserIsSignedInWithPasswordEvidenceAndResumesItsAuthorizeOnce() throws Exception {
    enable();
    var browser = new MockHttpSession();
    String tx = transactionId(beginLogin(f, browser));
    String email = "same-" + UUID.randomUUID() + "@example.test";
    assertEquals(202, register(browser, tx, email, null, null).getResponse().getStatus());
    String credential = linkFor(email);
    String before = browser.getId();
    String username = "s" + UUID.randomUUID().toString().substring(0, 8);

    var done = confirmIn(browser, credential, username);
    assertEquals(200, done.getResponse().getStatus());
    var body = new tools.jackson.databind.ObjectMapper().readTree(done.getResponse().getContentAsString());
    assertEquals("created", body.get("outcome").asText());
    String next = body.get("continue").asText();
    assertTrue(next.startsWith("/auth-server/authorize"), next);
    assertTrue(next.contains(tx), "retoma la misma transacción");
    var session = (MockHttpSession) done.getRequest().getSession(false);
    assertNotEquals(before, session.getId(), "nuevo identificador de sesión");
    assertEquals(username, signedInUser(session));
    assertEquals(List.of("pwd"), es.construk.authserver.web.AuthenticationEvidence.get(session).methods());
    String userId = users.findByUsername(username).orElseThrow().getUserId();
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from audit_log where action = 'SELF_REGISTRATION_SIGNED_IN' and target_id = ?",
            Integer.class,
            userId));
    // Same bookkeeping as a password sign-in: the access is in the history, and a fresh CSRF token.
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from oidc_auth_login_event where user_id = ? and success = true",
            Integer.class,
            userId));
    assertNotNull(done.getResponse().getCookie("XSRF-TOKEN"), "token CSRF nuevo tras autenticarse");
    // The binding is single use: nothing else in this session can reuse it.
    assertTrue(
        ((java.util.Map<?, ?>) session.getAttribute("selfreg.pending")).isEmpty(), "vínculo consumido");
  }

  @Test
  void anotherBrowserGetsTheAccountButNoSessionAndNoContinuation() throws Exception {
    enable();
    var browser = new MockHttpSession();
    String tx = transactionId(beginLogin(f, browser));
    String email = "other-" + UUID.randomUUID() + "@example.test";
    register(browser, tx, email, null, null);
    String credential = linkFor(email);
    var other = new MockHttpSession();
    var done = confirmIn(other, credential, "o" + UUID.randomUUID().toString().substring(0, 8));
    assertEquals(200, done.getResponse().getStatus());
    assertFalse(done.getResponse().getContentAsString().contains("continue"));
    assertNull(signedInUser(other));
    assertNull(signedInUser(browser), "el navegador original tampoco entra solo");
    var none = confirmIn(null, linkFor(email), "n" + UUID.randomUUID().toString().substring(0, 8));
    assertFalse(none.getResponse().getContentAsString().contains("continue"));
  }

  @Test
  void aRequestMadeWithoutTheBrowserBindingOrBoundToAnotherAppNeverSignsIn() throws Exception {
    enable();
    var browser = new MockHttpSession();
    String tx = transactionId(beginLogin(f, browser));
    // A link of another app, artificially bound to this browser's transaction of the first app.
    var otherApp = fixture(true);
    String otherCode = otherApp.client().getApp().getCode();
    Role role = new Role();
    role.setApp(otherApp.client().getApp());
    role.setName("buyer");
    roles.save(role);
    admin.configure(otherCode, true, "buyer", null, null);
    String email = "cross-" + UUID.randomUUID() + "@example.test";
    registration.request(otherCode, email, null, ip());
    String credential = linkFor(email);
    browser.setAttribute(
        "selfreg.pending", new java.util.LinkedHashMap<>(java.util.Map.of(credential.substring(0, 36), tx)));
    var done = confirmIn(browser, credential, "x" + UUID.randomUUID().toString().substring(0, 8));
    assertEquals(200, done.getResponse().getStatus());
    assertFalse(done.getResponse().getContentAsString().contains("continue"));
    assertNull(signedInUser(browser));
  }

  @Test
  void anExpiredLoginTransactionFallsBackToTheCurrentAnswer() throws Exception {
    enable();
    var browser = new MockHttpSession();
    String tx = transactionId(beginLogin(f, browser));
    String email = "late-" + UUID.randomUUID() + "@example.test";
    register(browser, tx, email, null, null);
    String credential = linkFor(email);
    browser.removeAttribute("auth.transactions"); // the 10-minute login transaction is gone
    var done = confirmIn(browser, credential, "l" + UUID.randomUUID().toString().substring(0, 8));
    assertEquals(200, done.getResponse().getStatus());
    assertFalse(done.getResponse().getContentAsString().contains("continue"));
    assertNull(signedInUser(browser));
  }
}
