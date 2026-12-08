package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Audience;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ClientAudience;
import es.construk.authserver.jpa.entity.ClientAudienceId;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.ops.RetentionService;
import es.construk.authserver.service.AccountDataService;
import es.construk.authserver.service.AdminAppWebhookService;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.authserver.service.ErasureTrailService;
import es.construk.authserver.service.PrivilegedStepUp;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.jdbc.Sql;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

/**
 * AR-8 (Residencia D-166): al borrar una cuenta se aparta su identificación mínima y su rastro
 * solo si una aplicación vinculada lo pide (o hay copia global o retención por incidente), cada
 * aplicación ve solo lo suyo, toda consulta queda en la auditoría y la retención lo borra al
 * vencer el plazo salvo que un incidente lo retenga.
 */
@Sql(
    statements = {
      // RetentionService touches these non-entity tables (same shape as RetentionServiceTest).
      "CREATE TABLE IF NOT EXISTS oidc_client_assertion_replay ("
          + "id varchar(64) NOT NULL PRIMARY KEY, client_id varchar(100) NOT NULL, "
          + "expires_at timestamp with time zone NOT NULL)",
      "CREATE TABLE IF NOT EXISTS oidc_federated_logout_replay ("
          + "id varchar(64) PRIMARY KEY, expires_at timestamp with time zone NOT NULL)",
      "CREATE TABLE IF NOT EXISTS oidc_pushed_authorization_request ("
          + "id varchar(64) PRIMARY KEY, client_id varchar(100) NOT NULL,"
          + "request_parameters text NOT NULL, created_at timestamp with time zone NOT NULL,"
          + "expires_at timestamp with time zone NOT NULL, consumed_at timestamp with time zone)"
    })
class ErasureTrailTest extends SecurityFlowTestSupport {
  private static final String SECRET = "trail-machine-secret";

  @MockitoBean PrivilegedStepUp stepUp;
  @MockitoBean es.construk.authserver.service.BackchannelDestinationPolicy destinationPolicy;
  @Autowired AccountDataService accountData;
  @Autowired ErasureTrailService trail;
  @Autowired AuthLoginEventService loginEvents;
  @Autowired AdminAppWebhookService webhooks;
  @Autowired OutboxEventRepository outbox;
  @Autowired RetentionService retention;
  @Autowired ObjectMapper json;
  @Autowired org.springframework.transaction.support.TransactionTemplate txTemplate;

  record Side(App app, Client client, Role role, User admin) {}

  @BeforeEach
  @SuppressWarnings("unchecked")
  void stepUpRuns() {
    when(stepUp.execute(anyString(), any()))
        .thenAnswer(inv -> ((Supplier<Object>) inv.getArgument(1)).get());
  }

  @AfterEach
  void clearContext() {
    SecurityContextHolder.clearContext();
  }

  Side side() {
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    App app = new App();
    app.setCode("TR-" + suffix);
    app.setName("Trail " + suffix);
    app = apps.save(app);
    Audience audience = new Audience();
    audience.setApp(app);
    audience.setAud("auth-server-machine:" + app.getCode());
    audience = audiences.save(audience);
    Role role = new Role();
    role.setApp(app);
    role.setName("member");
    role = roles.save(role);
    Client client = new Client("tr-" + suffix);
    client.setApp(app);
    client.setConfidential(true);
    client.setClientSecretHash(passwords.encode(SECRET));
    client.setAccessTokenTtl(300);
    ClientGrantType grant = new ClientGrantType();
    grant.setClient(client);
    grant.setGrantType("client_credentials");
    client.getAllowedGrantTypes().add(grant);
    for (String scope : new String[] {"users.trail", "users.read"}) {
      ClientScope allowed = new ClientScope();
      allowed.setClient(client);
      allowed.setScope(scope);
      client.getAllowedScopes().add(allowed);
    }
    client = clients.saveAndFlush(client);
    ClientAudience binding = new ClientAudience();
    binding.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
    binding.setClient(client);
    binding.setAudience(audience);
    clientAudiences.saveAndFlush(binding);
    User admin = user("admin-" + suffix);
    jdbc.update(
        "INSERT INTO oidc_app_admin_user (app_id, user_id) VALUES (?, ?)",
        app.getId(),
        admin.getUserId());
    return new Side(app, client, role, admin);
  }

  User user(String name) {
    User user = new User();
    user.setUsername(name + "-" + UUID.randomUUID().toString().substring(0, 6));
    user.setEmail(user.getUsername() + "@example.test");
    user.setPasswordHash(passwords.encode("TestPassword123!"));
    user.setPasswordChangedAt(Instant.now());
    return users.save(user);
  }

  User member(Side... sides) {
    User user = user("worker");
    for (Side side : sides) {
      UserRole ur = new UserRole();
      ur.setId(new UserRoleId(user.getUserId(), side.role().getId()));
      ur.setUser(user);
      ur.setRole(side.role());
      userRoles.save(ur);
    }
    jdbc.update(
        "INSERT INTO oidc_user_profile (user_id, display_name, updated_at) VALUES (?, ?, ?)",
        user.getUserId(),
        "Persona de prueba",
        Timestamp.from(Instant.now()));
    return user;
  }

  void signIn(User user, Side side, String ip, String sid) {
    loginEvents.logEvent(
        user.getUserId(), side.client().getClientId(), "PASSWORD", true, null, ip, "Firefox/130");
    loginEvents.logSuccessLogin(
        user.getUserId(), side.client().getClientId(), ip, "Firefox/130", null, null, null, sid);
  }

  void keepTrail(Side side, Integer days, String mode) {
    trail.setPolicy(
        side.app().getCode(), new ErasureTrailService.PolicyRequest(true, days, mode));
  }

  void eraseAs(String actor, String userId) {
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken(actor, null, java.util.List.of()));
    accountData.erase(userId);
    SecurityContextHolder.clearContext();
  }

  RequestPostProcessor appAdmin(Side side) {
    return opaqueToken()
        .attributes(
            a -> {
              a.put("sub", side.admin().getUserId());
              a.put("aud", "GLOBAL_ADMIN");
              a.put("client_id", side.client().getClientId());
            })
        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_admin"));
  }

  RequestPostProcessor superadmin() {
    return opaqueToken()
        .attributes(
            a -> {
              a.put("sub", "bootstrap");
              a.put("aud", "GLOBAL_ADMIN");
              a.put("client_id", "trail-test");
            })
        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_superadmin"));
  }

  String machineToken(Side side, String scope) throws Exception {
    var result =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .header(
                        "Authorization",
                        "Basic "
                            + Base64.getEncoder()
                                .encodeToString(
                                    (side.client().getClientId() + ":" + SECRET)
                                        .getBytes(StandardCharsets.UTF_8)))
                    .param("grant_type", "client_credentials")
                    .param("scope", scope))
            .andExpect(status().isOk())
            .andReturn();
    return com.jayway.jsonpath.JsonPath.read(
        result.getResponse().getContentAsString(), "$.access_token");
  }

  org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder machine(
      HttpMethod method, String path, String token) {
    return request(method, "/auth-server/provision/apps" + path)
        .contextPath("/auth-server")
        .contentType(MediaType.APPLICATION_JSON)
        .header("Authorization", "Bearer " + token);
  }

  long count(String sql, Object... args) {
    Long n = jdbc.queryForObject(sql, Long.class, args);
    return n == null ? 0 : n;
  }

  @Test
  void offByDefaultTheErasureKeepsNothingAndStillWarnsLinkedApps() {
    Side a = side();
    webhooks.configure(a.app().getCode(), true, "https://hooks.example.test/in");
    User worker = member(a);
    signIn(worker, a, "203.0.113.7", "sid-default");
    outbox.deleteAll();

    eraseAs("bootstrap", worker.getUserId());

    assertEquals(0, count("SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ?", worker.getUserId()));
    assertEquals(0, count("SELECT COUNT(*) FROM audit_log WHERE action = 'TRAIL_CAPTURE' AND target_id = ?", worker.getUserId()));
    var events = outbox.findAll();
    assertEquals(1, events.size());
    var payload = json.readTree(events.get(0).getPayload());
    assertEquals("user.deleted", payload.get("type").asString());
    assertEquals(worker.getUserId(), payload.get("sub").asString());
    assertEquals("admin", payload.get("origin").asString());
  }

  @Test
  void anAppThatKeepsTheTrailSeesOnlyItsOwnPartAndEveryLookIsAudited() throws Exception {
    Side a = side();
    Side b = side();
    keepTrail(a, 90, null);
    User worker = member(a, b);
    signIn(worker, a, "203.0.113.10", "sid-a");
    signIn(worker, b, "198.51.100.20", "sid-b");
    String email = worker.getEmail();
    String id = worker.getUserId();

    eraseAs(id, id);

    // The account is anonymized as before, and app A keeps the minimum identity.
    assertNull(users.findById(id).orElseThrow().getEmail());
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ? AND last_email = ? AND origin = 'SELF'", id, email));
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_erased_account_app WHERE app_code = ?", a.app().getCode()));
    assertEquals(0, count("SELECT COUNT(*) FROM oidc_erased_account_app WHERE app_code = ?", b.app().getCode()));
    // Only accesses through app A's client are set aside (no global copy).
    String vault = "SELECT COUNT(*) FROM oidc_erased_account_access x JOIN oidc_erased_account e"
        + " ON e.id = x.erased_id WHERE e.user_id = ?";
    assertEquals(0, count(vault + " AND (x.app_code IS NULL OR x.app_code <> ?)", id, a.app().getCode()));
    assertEquals(2, count(vault + " AND x.app_code = ?", id, a.app().getCode()));

    String app = a.app().getCode();
    mvc.perform(get("/admin/apps/" + app + "/erased-accounts").with(appAdmin(a)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].userId").value(id))
        .andExpect(jsonPath("$[0].ultimoCorreo").value(email))
        .andExpect(jsonPath("$[0].nombre").value("Persona de prueba"))
        .andExpect(jsonPath("$[0].origen").value("SELF"));
    mvc.perform(get("/admin/apps/" + app + "/erased-accounts/" + id).with(appAdmin(a)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.accesosTotal").value(2))
        .andExpect(jsonPath("$.accesos[?(@.origen == 'SIGN_IN')].sid").value("sid-a"))
        .andExpect(jsonPath("$.accesos[0].ip").value("203.0.113.10"))
        .andExpect(jsonPath("$.accesos[?(@.ip == '198.51.100.20')]").isEmpty());
    assertTrue(count("SELECT COUNT(*) FROM audit_log WHERE action = 'TRAIL_LIST' AND app_code = ?", app) >= 1);
    assertEquals(1, count("SELECT COUNT(*) FROM audit_log WHERE action = 'TRAIL_VIEW' AND target_id = ?", id));

    // Cross-app: app B's admin and app B's machine neither list nor open it; same 404 as a ghost.
    mvc.perform(get("/admin/apps/" + b.app().getCode() + "/erased-accounts").with(appAdmin(b)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$").isEmpty());
    mvc.perform(get("/admin/apps/" + app + "/erased-accounts").with(appAdmin(b)))
        .andExpect(status().isForbidden());
    mvc.perform(get("/admin/apps/" + b.app().getCode() + "/erased-accounts/" + id).with(appAdmin(b)))
        .andExpect(status().isNotFound());
    mvc.perform(get("/admin/apps/" + b.app().getCode() + "/erased-accounts/ghost").with(appAdmin(b)))
        .andExpect(status().isNotFound());

    // By machine: users.trail of app A works; without the scope, 403; app B's token, 403.
    String token = machineToken(a, "users.trail");
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/erased-accounts", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].userId").value(id));
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/erased-accounts", machineToken(a, "users.read")))
        .andExpect(status().isForbidden());
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/erased-accounts", machineToken(b, "users.trail")))
        .andExpect(status().isForbidden());
    // The superadmin sees everything with GLOBAL.
    mvc.perform(get("/admin/apps/GLOBAL/erased-accounts/" + id).with(superadmin()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.cuentaBorrada.userId").value(id));
    mvc.perform(get("/admin/apps/GLOBAL/erased-accounts").with(appAdmin(a)))
        .andExpect(status().isForbidden());
  }

  @Test
  void theExportCarriesItsDateAndAFingerprintRecordedInTheAuditLog() throws Exception {
    Side a = side();
    keepTrail(a, null, null);
    User worker = member(a);
    signIn(worker, a, "203.0.113.30", "sid-x");
    eraseAs("bootstrap", worker.getUserId());

    var result =
        mvc.perform(
                get("/admin/apps/" + a.app().getCode() + "/trail/" + worker.getUserId() + "/export")
                    .with(appAdmin(a)))
            .andExpect(status().isOk())
            .andExpect(header().string("Cache-Control", "no-store"))
            .andReturn();
    var body = json.readTree(result.getResponse().getContentAsString());
    String content = body.get("content").asString();
    String sha =
        HexFormat.of()
            .formatHex(
                MessageDigest.getInstance("SHA-256").digest(content.getBytes(StandardCharsets.UTF_8)));
    assertEquals(sha, body.get("sha256").asString());
    assertEquals(sha, result.getResponse().getHeader("X-Trail-SHA256"));
    var doc = json.readTree(content);
    assertEquals(body.get("generated").asString(), doc.get("generado").asString());
    boolean sawSid = false;
    for (var access : doc.get("accesos"))
      sawSid |= "SIGN_IN".equals(access.get("origen").asString()) && "sid-x".equals(access.get("sid").asString());
    assertTrue(sawSid, "the sign-in keeps its sid");
    assertEquals(1, count("SELECT COUNT(*) FROM audit_log WHERE action = 'TRAIL_EXPORT' AND details LIKE ?", "sha256=" + sha + "%"));
  }

  @Test
  void anIncidentHoldKeepsLiveRecordsFromRetentionUntilReleasedAndIsScopedToTheApp() throws Exception {
    Side a = side();
    Side b = side();
    User worker = member(a);
    signIn(worker, a, "203.0.113.40", "sid-old");
    jdbc.update(
        "UPDATE oidc_auth_login_event SET created_at = ? WHERE user_id = ?",
        Timestamp.from(Instant.now().minus(Duration.ofDays(200))),
        worker.getUserId());
    jdbc.update(
        "UPDATE oidc_auth_success_login SET \"at\" = ? WHERE user_id = ?",
        Timestamp.from(Instant.now().minus(Duration.ofDays(200))),
        worker.getUserId());

    // App B has nothing to do with the person: same 404 as a missing one.
    // A live person's accesses are not open to the app admin without a hold (superadmin only).
    mvc.perform(get("/admin/apps/" + a.app().getCode() + "/erased-accounts/" + worker.getUserId()).with(appAdmin(a)))
        .andExpect(status().isNotFound());
    String body = "{\"userId\":\"" + worker.getUserId() + "\",\"reason\":\"Expediente 7/2026\"}";
    mvc.perform(post("/admin/apps/" + b.app().getCode() + "/trail-holds").with(appAdmin(b))
            .contentType(MediaType.APPLICATION_JSON).content(body))
        .andExpect(status().isNotFound());
    mvc.perform(post("/admin/apps/" + a.app().getCode() + "/trail-holds").with(appAdmin(a))
            .contentType(MediaType.APPLICATION_JSON).content("{\"userId\":\"" + worker.getUserId() + "\"}"))
        .andExpect(status().isUnprocessableEntity());
    var created =
        mvc.perform(post("/admin/apps/" + a.app().getCode() + "/trail-holds").with(appAdmin(a))
                .contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.motivo").value("Expediente 7/2026"))
            .andReturn();
    String holdId = json.readTree(created.getResponse().getContentAsString()).get("id").asString();

    mvc.perform(get("/admin/apps/" + a.app().getCode() + "/erased-accounts/" + worker.getUserId()).with(appAdmin(a)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.accesos[0].ip").value("203.0.113.40"));
    retention.run();
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_auth_login_event WHERE user_id = ?", worker.getUserId()));
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_auth_success_login WHERE user_id = ? AND sid = 'sid-old' AND ip_address IS NOT NULL", worker.getUserId()));

    // App B cannot release app A's hold; a release needs a reason; a second release is a conflict.
    mvc.perform(post("/admin/apps/" + b.app().getCode() + "/trail-holds/" + holdId + "/release")
            .with(appAdmin(b)).contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"x\"}"))
        .andExpect(status().isNotFound());
    mvc.perform(post("/admin/apps/" + a.app().getCode() + "/trail-holds/" + holdId + "/release")
            .with(appAdmin(a)).contentType(MediaType.APPLICATION_JSON).content("{}"))
        .andExpect(status().isUnprocessableEntity());
    mvc.perform(post("/admin/apps/" + a.app().getCode() + "/trail-holds/" + holdId + "/release")
            .with(appAdmin(a)).contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"Caso cerrado\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.liberada").isNotEmpty());
    mvc.perform(post("/admin/apps/" + a.app().getCode() + "/trail-holds/" + holdId + "/release")
            .with(appAdmin(a)).contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"otra\"}"))
        .andExpect(status().isConflict());
    assertEquals(1, count("SELECT COUNT(*) FROM audit_log WHERE action = 'TRAIL_HOLD' AND target_id = ?", worker.getUserId()));
    assertEquals(1, count("SELECT COUNT(*) FROM audit_log WHERE action = 'TRAIL_RELEASE' AND target_id = ?", worker.getUserId()));

    retention.run();
    assertEquals(0, count("SELECT COUNT(*) FROM oidc_auth_login_event WHERE user_id = ?", worker.getUserId()));
    assertEquals(0, count("SELECT COUNT(*) FROM oidc_auth_success_login WHERE user_id = ? AND (ip_address IS NOT NULL OR sid IS NOT NULL)", worker.getUserId()));
  }

  @Test
  void theSetAsideTrailGoesWhenItsTermEndsUnlessAHoldKeepsIt() {
    Side a = side();
    keepTrail(a, 30, null);
    User kept = member(a);
    User gone = member(a);
    signIn(kept, a, "203.0.113.50", "sid-k");
    signIn(gone, a, "203.0.113.51", "sid-g");
    eraseAs("bootstrap", kept.getUserId());
    eraseAs("bootstrap", gone.getUserId());
    trail.hold(
        a.app().getCode(),
        new ErasureTrailService.HoldRequest(kept.getUserId(), "Denuncia en curso", null, null));
    jdbc.update(
        "UPDATE oidc_erased_account_app SET keep_until = ? WHERE app_code = ?",
        Timestamp.from(Instant.now().minus(Duration.ofDays(1))),
        a.app().getCode());

    retention.run();

    assertEquals(0, count("SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ?", gone.getUserId()));
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ?", kept.getUserId()));
    assertEquals(2, count("SELECT COUNT(*) FROM oidc_erased_account_access x JOIN oidc_erased_account e ON e.id = x.erased_id WHERE e.user_id = ?", kept.getUserId()));
  }

  @Test
  void aWorkAccountCanTurnEraseMyAccountIntoARequestToItsApp() throws Exception {
    Side a = side();
    webhooks.configure(a.app().getCode(), true, "https://hooks.example.test/in");
    // Only the superadmin sets the policy.
    mvc.perform(put("/admin/apps/" + a.app().getCode() + "/erasure-policy").with(appAdmin(a))
            .contentType(MediaType.APPLICATION_JSON).content("{\"selfEraseMode\":\"REQUEST\"}"))
        .andExpect(status().isForbidden());
    mvc.perform(put("/admin/apps/" + a.app().getCode() + "/erasure-policy").with(superadmin())
            .contentType(MediaType.APPLICATION_JSON).content("{\"selfEraseMode\":\"NOPE\"}"))
        .andExpect(status().isUnprocessableEntity());
    mvc.perform(put("/admin/apps/" + a.app().getCode() + "/erasure-policy").with(superadmin())
            .contentType(MediaType.APPLICATION_JSON).content("{\"keepTrail\":true,\"trailDays\":10}"))
        .andExpect(status().isUnprocessableEntity());
    mvc.perform(put("/admin/apps/" + a.app().getCode() + "/erasure-policy").with(superadmin())
            .contentType(MediaType.APPLICATION_JSON).content("{\"selfEraseMode\":\"REQUEST\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.selfEraseMode").value("REQUEST"))
        .andExpect(jsonPath("$.keepTrail").value(false));
    mvc.perform(get("/admin/apps/" + a.app().getCode() + "/erasure-policy").with(appAdmin(a)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.effectiveDays").value(365));
    User worker = member(a);
    String id = worker.getUserId();
    outbox.deleteAll();

    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken(id, null, java.util.List.of()));
    assertEquals("REQUEST", trail.preview(id).get("modo"));
    var outcome = accountData.eraseOrRequest(id);
    accountData.eraseOrRequest(id); // a second click does not duplicate it
    SecurityContextHolder.clearContext();

    assertFalse(outcome.erased());
    assertEquals(java.util.List.of(a.app().getCode()), outcome.requestedApps());
    assertNotNull(users.findById(id).orElseThrow().getEmail(), "nothing erased");
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_erasure_request WHERE user_id = ? AND status = 'PENDING'", id));
    var events = outbox.findAll();
    assertEquals(1, events.size());
    assertEquals("user.erasure_requested", json.readTree(events.get(0).getPayload()).get("type").asString());

    mvc.perform(get("/admin/apps/" + a.app().getCode() + "/erasure-requests").with(appAdmin(a)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].userId").value(id))
        .andExpect(jsonPath("$[0].estado").value("PENDING"));
    Side other = side();
    mvc.perform(get("/admin/apps/" + other.app().getCode() + "/erasure-requests").with(appAdmin(other)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$").isEmpty());

    // A superadmin erasing the account closes the request.
    eraseAs("bootstrap", id);
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_erasure_request WHERE user_id = ? AND status = 'DONE'", id));
  }

  @Test
  void requestsAreResolvedOnlyByTheirApp() {
    Side a = side();
    Side b = side();
    keepTrail(a, null, "REQUEST");
    User worker = member(a);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new UsernamePasswordAuthenticationToken(worker.getUserId(), null, java.util.List.of()));
    accountData.eraseOrRequest(worker.getUserId());
    SecurityContextHolder.clearContext();
    String requestId =
        jdbc.queryForObject(
            "SELECT id FROM oidc_erasure_request WHERE user_id = ?", String.class, worker.getUserId());
    assertEquals(
        404,
        assertThrows(
                ResponseStatusException.class,
                () -> trail.resolveRequest(b.app().getCode(), requestId, "DONE", null))
            .getStatusCode()
            .value());
    assertEquals(
        422,
        assertThrows(
                ResponseStatusException.class,
                () -> trail.resolveRequest(a.app().getCode(), requestId, "MAYBE", null))
            .getStatusCode()
            .value());
    assertEquals(
        "CANCELLED",
        trail.resolveRequest(a.app().getCode(), requestId, "CANCELLED", "Sigue trabajando").get("estado"));
    assertEquals(
        409,
        assertThrows(
                ResponseStatusException.class,
                () -> trail.resolveRequest(a.app().getCode(), requestId, "DONE", null))
            .getStatusCode()
            .value());
  }

  @Test
  void aHoldMadeBeforeTheErasureSetsTheTrailAsideEvenWithThePolicyOff() {
    Side a = side();
    User worker = member(a);
    signIn(worker, a, "203.0.113.60", "sid-h");
    trail.hold(
        a.app().getCode(),
        new ErasureTrailService.HoldRequest(
            worker.getUserId(),
            "Incidente",
            Instant.now().minus(Duration.ofDays(1)),
            Instant.now().plus(Duration.ofDays(1))));
    eraseAs("bootstrap", worker.getUserId());
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_erased_account_app WHERE app_code = ?", a.app().getCode()));
    assertEquals(
        422,
        assertThrows(
                ResponseStatusException.class,
                () ->
                    trail.hold(
                        a.app().getCode(),
                        new ErasureTrailService.HoldRequest(
                            worker.getUserId(),
                            "Al revés",
                            Instant.now(),
                            Instant.now().minus(Duration.ofDays(2)))))
            .getStatusCode()
            .value());
  }

  @Test
  void aMachineReadsExportsHoldsAndResolvesOnlyForItsApp() throws Exception {
    Side a = side();
    Side b = side();
    keepTrail(a, null, "REQUEST");
    User gone = member(a);
    signIn(gone, a, "203.0.113.70", "sid-m");
    eraseAs("bootstrap", gone.getUserId());
    User asking = member(a);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new UsernamePasswordAuthenticationToken(asking.getUserId(), null, java.util.List.of()));
    assertTrue((Boolean) trail.preview(asking.getUserId()).get("conservaRastro"));
    accountData.eraseOrRequest(asking.getUserId());
    SecurityContextHolder.clearContext();

    String app = a.app().getCode();
    String token = machineToken(a, "users.trail");
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/erasure-policy", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.keepTrail").value(true));
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/erased-accounts/" + gone.getUserId() + "?limit=1", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.accesosTotal").value(2))
        .andExpect(jsonPath("$.accesos.length()").value(1));
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/trail/" + gone.getUserId() + "/export", token))
        .andExpect(status().isOk())
        .andExpect(header().exists("X-Trail-SHA256"))
        .andExpect(jsonPath("$.algorithm").value("SHA-256"));
    var held =
        mvc.perform(machine(HttpMethod.POST, "/" + app + "/trail-holds", token)
                .content("{\"userId\":\"" + gone.getUserId() + "\",\"reason\":\"Incidente 3\"}"))
            .andExpect(status().isCreated())
            .andReturn();
    String holdId = json.readTree(held.getResponse().getContentAsString()).get("id").asString();
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/trail-holds", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].id").value(holdId));
    mvc.perform(machine(HttpMethod.GET, "/" + app + "/erased-accounts", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].retenida").value(true));
    mvc.perform(machine(HttpMethod.POST, "/" + app + "/trail-holds/" + holdId + "/release", token)
            .content("{\"reason\":\"Cerrado\"}"))
        .andExpect(status().isOk());
    var requests =
        mvc.perform(machine(HttpMethod.GET, "/" + app + "/erasure-requests", token))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].userId").value(asking.getUserId()))
            .andReturn();
    String requestId = json.readTree(requests.getResponse().getContentAsString()).get(0).get("id").asString();
    // App B's machine cannot see or touch app A's records.
    String other = machineToken(b, "users.trail");
    mvc.perform(machine(HttpMethod.GET, "/" + b.app().getCode() + "/erased-accounts/" + gone.getUserId(), other))
        .andExpect(status().isNotFound());
    mvc.perform(machine(HttpMethod.POST, "/" + b.app().getCode() + "/erasure-requests/" + requestId + "/resolve", other)
            .content("{\"status\":\"DONE\"}"))
        .andExpect(status().isNotFound());
    mvc.perform(machine(HttpMethod.POST, "/" + app + "/erasure-requests/" + requestId + "/resolve", token)
            .content("{\"status\":\"DONE\",\"note\":\"Bloqueada en la residencia\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.estado").value("DONE"));

    // Portal listings for the app admin and the superadmin.
    mvc.perform(get("/admin/apps/" + app + "/trail-holds").with(appAdmin(a)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].liberada").isNotEmpty());
    mvc.perform(get("/admin/apps/GLOBAL/trail-holds").with(superadmin())).andExpect(status().isOk());
    mvc.perform(get("/admin/apps/GLOBAL/erasure-requests").with(superadmin())).andExpect(status().isOk());
    mvc.perform(get("/admin/apps/GLOBAL/erased-accounts").with(superadmin()))
        .andExpect(status().isOk());
    mvc.perform(get("/admin/apps/" + app + "/trail/" + gone.getUserId() + "/export?offset=1&limit=5").with(superadmin()))
        .andExpect(status().isOk());
    mvc.perform(post("/admin/apps/" + app + "/erasure-requests/" + requestId + "/resolve").with(appAdmin(a))
            .contentType(MediaType.APPLICATION_JSON).content("{\"status\":\"CANCELLED\"}"))
        .andExpect(status().isConflict());
    mvc.perform(get("/admin/user/" + asking.getUserId() + "/erasure-preview").with(superadmin()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.modo").value("REQUEST"))
        .andExpect(jsonPath("$.pendiente").isEmpty());
    mvc.perform(get("/admin/apps/NO-SUCH-APP/erasure-policy").with(superadmin()))
        .andExpect(status().isNotFound());
    mvc.perform(put("/admin/apps/GLOBAL/erasure-policy").with(superadmin())
            .contentType(MediaType.APPLICATION_JSON).content("{}"))
        .andExpect(status().isUnprocessableEntity());
  }

  @Test
  void theEraseEndpointAnswersErasedOrRequested() throws Exception {
    Side a = side();
    keepTrail(a, null, "REQUEST");
    User worker = member(a);
    RequestPostProcessor owner =
        opaqueToken()
            .attributes(
                attrs -> {
                  attrs.put("sub", worker.getUserId());
                  attrs.put("aud", "GLOBAL_ADMIN");
                  attrs.put("client_id", a.client().getClientId());
                })
            .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_user"));
    mvc.perform(post("/admin/user/" + worker.getUserId() + "/erase").with(owner))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.erased").value(false))
        .andExpect(jsonPath("$.requested").value(true))
        .andExpect(jsonPath("$.apps[0]").value(a.app().getCode()));
    mvc.perform(get("/admin/user/" + worker.getUserId() + "/erasure-preview").with(owner))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.pendiente[0]").value(a.app().getCode()));
    // The superadmin erases for real: the app keeps the trail with origin ADMIN.
    mvc.perform(post("/admin/user/" + worker.getUserId() + "/erase").with(superadmin()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.erased").value(true));
    assertEquals(1, count("SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ? AND origin = 'ADMIN'", worker.getUserId()));
  }

  int statusOf(org.junit.jupiter.api.function.Executable call) {
    return assertThrows(ResponseStatusException.class, call).getStatusCode().value();
  }

  @Test
  void thePolicyRejectsWhatItCannotKeepAndDefaultsToTheCurrentErasure() {
    Side a = side();
    String app = a.app().getCode();
    var none = trail.policy(app);
    assertFalse(none.keepTrail());
    assertEquals("ERASE", none.selfEraseMode());
    assertEquals(422, statusOf(() -> trail.setPolicy("GLOBAL", null)));
    assertEquals(404, statusOf(() -> trail.setPolicy("NO-APP-" + UUID.randomUUID(), null)));
    assertEquals(404, statusOf(() -> trail.policy(null)));
    assertEquals(
        422, statusOf(() -> trail.setPolicy(app, new ErasureTrailService.PolicyRequest(true, 29, null))));
    assertEquals(
        422,
        statusOf(() -> trail.setPolicy(app, new ErasureTrailService.PolicyRequest(true, 3651, null))));
    assertEquals(
        422,
        statusOf(() -> trail.setPolicy(app, new ErasureTrailService.PolicyRequest(true, 60, "MAYBE"))));
    var off = trail.setPolicy(app, null);
    assertFalse(off.keepTrail());
    assertEquals("ERASE", off.selfEraseMode());
    var kept = trail.setPolicy(app, new ErasureTrailService.PolicyRequest(true, 90, null));
    assertTrue(kept.keepTrail());
    assertEquals(90, kept.trailDays());
    assertEquals("ERASE", kept.selfEraseMode());
  }

  @Test
  void aHoldNeedsAPersonOfTheAppAndAClearReason() {
    Side a = side();
    Side b = side();
    String app = a.app().getCode();
    User worker = member(a);
    String id = worker.getUserId();
    assertEquals(422, statusOf(() -> trail.hold(app, null)));
    assertEquals(
        422, statusOf(() -> trail.hold(app, new ErasureTrailService.HoldRequest(null, "x", null, null))));
    assertEquals(
        422, statusOf(() -> trail.hold(app, new ErasureTrailService.HoldRequest(" ", "x", null, null))));
    assertEquals(
        422, statusOf(() -> trail.hold(app, new ErasureTrailService.HoldRequest(id, null, null, null))));
    assertEquals(
        422, statusOf(() -> trail.hold(app, new ErasureTrailService.HoldRequest(id, "  ", null, null))));
    assertEquals(
        422,
        statusOf(
            () -> trail.hold(app, new ErasureTrailService.HoldRequest(id, "x".repeat(501), null, null))));
    assertEquals(
        422,
        statusOf(
            () -> trail.hold(app, new ErasureTrailService.HoldRequest(id, "Bell\u0007", null, null))));
    // Not a person of app B: neither linked nor with accesses through its clients.
    assertEquals(
        404,
        statusOf(
            () ->
                trail.hold(
                    b.app().getCode(), new ErasureTrailService.HoldRequest(id, "Ajena", null, null))));
    assertEquals(
        404,
        statusOf(
            () ->
                trail.hold(
                    "GLOBAL",
                    new ErasureTrailService.HoldRequest("no-such-user", "Nadie", null, null))));
    // Signing in through a client of app B relates the person to B without a link.
    signIn(worker, b, "203.0.113.91", "sid-b");
    assertNotNull(
        trail
            .hold(b.app().getCode(), new ErasureTrailService.HoldRequest(id, "Accesos", null, null))
            .get("id"));
    var since =
        trail.hold(
            app,
            new ErasureTrailService.HoldRequest(
                id, "Denuncia\nsegunda línea", Instant.now().minus(Duration.ofDays(3)), null));
    assertNotNull(since.get("id"));
    // A superadmin holds anybody who exists, and releases any hold.
    var global =
        trail.hold("GLOBAL", new ErasureTrailService.HoldRequest(id, "Requerimiento", null, null));
    assertEquals(422, statusOf(() -> trail.release(app, (String) since.get("id"), null)));
    assertEquals(404, statusOf(() -> trail.release(app, "no-such-hold", "Fin")));
    assertEquals(404, statusOf(() -> trail.release(app, (String) global.get("id"), "Fin")));
    assertNotNull(trail.release("GLOBAL", (String) since.get("id"), "Archivado").get("liberada"));

    // The global hold sets the account aside for the superadmin even with every policy off.
    eraseAs("bootstrap", id);
    assertNotNull(
        jdbc.queryForObject(
            "SELECT keep_until FROM oidc_erased_account WHERE user_id = ?", Timestamp.class, id));
    assertTrue(trail.erasedAccounts("GLOBAL").stream().anyMatch(r -> id.equals(r.get("userId"))));
  }

  @Test
  void theSuperadminReadsAndExportsTheTrailOfAnyPersonThatExists() throws Exception {
    Side a = side();
    User worker = member(a);
    String id = worker.getUserId();
    signIn(worker, a, "203.0.113.90", "sid-g");
    // The app admin needs a hold of their app; the superadmin does not (live login history).
    assertEquals(404, statusOf(() -> trail.detail(a.app().getCode(), id, 0, 10)));
    assertEquals(404, statusOf(() -> trail.detail("GLOBAL", "no-such-user", 0, 10)));
    var page = trail.detail("GLOBAL", id, -5, 0);
    assertEquals(0, page.get("desde"));
    assertEquals(2L, ((Number) page.get("accesosTotal")).longValue());
    assertEquals(1, ((java.util.List<?>) trail.detail("GLOBAL", id, 1, 100_000).get("accesos")).size());
    var export = trail.export("GLOBAL", id, 0, 10);
    assertTrue(export.content().contains("\"aplicacion\":\"GLOBAL\""));
    assertTrue(export.content().contains("\"exportadoPor\":\"SYSTEM\""));
  }

  @Test
  void requestsAreResolvedOnceAndTheSuperadminCanResolveAny() {
    Side a = side();
    keepTrail(a, null, "REQUEST");
    User worker = member(a);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new UsernamePasswordAuthenticationToken(worker.getUserId(), null, java.util.List.of()));
    var first = accountData.eraseOrRequest(worker.getUserId());
    var again = accountData.eraseOrRequest(worker.getUserId());
    SecurityContextHolder.clearContext();
    assertFalse(first.erased());
    assertEquals(first.requestedApps(), again.requestedApps());
    assertEquals(
        1,
        count(
            "SELECT COUNT(*) FROM oidc_erasure_request WHERE user_id = ? AND status = 'PENDING'",
            worker.getUserId()));
    String requestId =
        jdbc.queryForObject(
            "SELECT id FROM oidc_erasure_request WHERE user_id = ?", String.class, worker.getUserId());
    assertEquals(404, statusOf(() -> trail.resolveRequest("GLOBAL", "no-such-request", "DONE", null)));
    var done = trail.resolveRequest("GLOBAL", requestId, "CANCELLED", "  ");
    assertEquals("CANCELLED", done.get("estado"));
    assertNull(done.get("nota"));
    User other = member(a);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new UsernamePasswordAuthenticationToken(other.getUserId(), null, java.util.List.of()));
    accountData.eraseOrRequest(other.getUserId());
    SecurityContextHolder.clearContext();
    String otherRequest =
        jdbc.queryForObject(
            "SELECT id FROM oidc_erasure_request WHERE user_id = ?", String.class, other.getUserId());
    assertNull(trail.resolveRequest(a.app().getCode(), otherRequest, "DONE", null).get("nota"));
    assertEquals(404, statusOf(() -> accountData.eraseOrRequest("no-such-user")));
  }

  @Test
  void selfErasureWithoutRequestAppsErasesAtOnce() {
    Side a = side();
    Side off = side();
    Side none = side();
    keepTrail(a, 30, "ERASE");
    trail.setPolicy(off.app().getCode(), null);
    User worker = member(a, off, none);
    var preview = trail.preview(worker.getUserId());
    assertEquals("ERASE", preview.get("modo"));
    assertEquals(30, preview.get("conservarDias"));
    assertEquals(java.util.List.of(a.app().getName()), preview.get("aplicacionesRastro"));
    SecurityContextHolder.getContext()
        .setAuthentication(
            new UsernamePasswordAuthenticationToken(worker.getUserId(), null, java.util.List.of()));
    assertTrue(accountData.eraseOrRequest(worker.getUserId()).erased());
    SecurityContextHolder.clearContext();
    assertEquals(
        1,
        count(
            "SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ? AND origin = 'SELF'",
            worker.getUserId()));
    // Capturing again keeps the first copy.
    txTemplate.executeWithoutResult(
        s -> trail.capture(worker.getUserId(), java.util.List.of(a.app()), "ADMIN"));
    assertEquals(
        1,
        count(
            "SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ? AND origin = 'SELF'",
            worker.getUserId()));
    // Never signed in: nothing set aside for the app, so the detail shows no accesses.
    var detail = trail.detail(a.app().getCode(), worker.getUserId(), 0, 10);
    assertNotNull(detail.get("cuentaBorrada"));
    assertEquals(0L, ((Number) detail.get("accesosTotal")).longValue());
  }

  @Test
  void releasingWithoutABodyAsksForTheReason() throws Exception {
    Side a = side();
    User worker = member(a);
    String holdId =
        (String)
            trail
                .hold(
                    a.app().getCode(),
                    new ErasureTrailService.HoldRequest(worker.getUserId(), "Incidente", null, null))
                .get("id");
    mvc.perform(
            post("/admin/apps/" + a.app().getCode() + "/trail-holds/" + holdId + "/release")
                .with(superadmin()))
        .andExpect(status().isUnprocessableEntity());
    String token = machineToken(a, "users.trail");
    mvc.perform(
            machine(
                HttpMethod.POST, "/" + a.app().getCode() + "/trail-holds/" + holdId + "/release", token))
        .andExpect(status().isUnprocessableEntity());
  }

  @Test
  void onlyRoleAndGroupEventsDependOnTheRoleSwitch() {
    assertFalse(es.construk.authserver.service.UserLifecycleEvents.isRoleEvent(null));
    assertFalse(es.construk.authserver.service.UserLifecycleEvents.isRoleEvent("user.deleted"));
    assertTrue(es.construk.authserver.service.UserLifecycleEvents.isRoleEvent("role.granted"));
    assertTrue(es.construk.authserver.service.UserLifecycleEvents.isRoleEvent("group.roles_changed"));
  }

  @Test
  void theGlobalTermsAreBounded() {
    assertThrows(
        IllegalArgumentException.class,
        () -> new es.construk.authserver.ops.ErasureTrailProperties(true, Duration.ofDays(10), null));
    assertThrows(
        IllegalArgumentException.class,
        () -> new es.construk.authserver.ops.ErasureTrailProperties(true, null, 0));
    assertThrows(
        IllegalArgumentException.class,
        () -> new es.construk.authserver.ops.ErasureTrailProperties(true, Duration.ofDays(3651), null));
    assertThrows(
        IllegalArgumentException.class,
        () -> new es.construk.authserver.ops.ErasureTrailProperties(true, null, 50_001));
    var defaults = new es.construk.authserver.ops.ErasureTrailProperties(null, null, null);
    assertFalse(defaults.enabled());
    assertEquals(365, defaults.retentionDays());
    assertEquals(5000, defaults.maxRows());
  }
}
