package es.construk.authserver;

import es.construk.authserver.jpa.entity.UserAppState;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.sendmail.EmailClient;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.*;
import org.springframework.test.web.servlet.request.*;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest(
    properties = {
      "spring.datasource.url=${audit.jdbc.url:jdbc:h2:mem:auth-audit;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE;LOCK_TIMEOUT=10000}",
      "spring.datasource.driver-class-name=${audit.jdbc.driver:org.h2.Driver}",
      "spring.datasource.username=${audit.jdbc.username:sa}",
      "spring.datasource.password=${audit.jdbc.password:}",
      "spring.jpa.hibernate.ddl-auto=${audit.jdbc.ddl:create-drop}",
      "app.pepper=test-only-audit-pepper-with-32-characters",
      "app.key-encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "oidc.issuer=https://auth.test/auth-server",
      "oidc.allowed-origins=https://client.test",
      "sendmail.smtp.host=127.0.0.1",
      "sendmail.smtp.username=test",
      "sendmail.smtp.password=test",
      "logging.level.root=WARN"
    })
@AutoConfigureMockMvc
class AdminApiIntegrationTest {
  @MockitoBean EmailClient mail;
  @MockitoBean es.construk.authserver.service.PrivilegedStepUp stepUp;
  @org.springframework.test.context.bean.override.mockito.MockitoSpyBean
  es.construk.authserver.service.EndpointPolicyService endpointPolicy;
  @Autowired MockMvc mvc;
  @Autowired ObjectMapper json;
  @Autowired AppRepository apps;
  @Autowired UserRepository users;
  @Autowired KeyRepository signingKeys;
  @Autowired es.construk.authserver.service.AdminKeyService signingKeyService;
  @Autowired AppAdminUserRepository managers;
  @Autowired ClientRepository clients;
  @Autowired OperationalLockRepository locks;
  @Autowired es.construk.authserver.security.AccountSecurityService accountSecurity;
  @Autowired UserAppStateRepository states;
  String code, id, identityClientId;

  @Test
  void concurrentPasswordFailuresAreAuditedWithoutLockingTheAccount() throws Exception {
    runConcurrently(() ->
        accountSecurity.onPwdFailure(code, identityClientId, "127.0.0.1", "concurrency-test"));
    assertEquals(
        6,
        jdbc.queryForObject(
            "select count(*) from oidc_auth_login_event"
                + " where user_id = ? and client_id = ? and kind = 'PASSWORD'"
                + " and success = false and reason = 'BAD_PASSWORD'",
            Integer.class,
            id,
            identityClientId));
    assertFalse(states.existsById(new UserAppKey(id, apps.findByCode(code).orElseThrow().getId())));
    assertTrue(accountSecurity.isPwdAllowed(id, identityClientId));
  }

  @Test
  void concurrentAuthenticatedMfaFailuresRetainTheLockThreshold() throws Exception {
    runConcurrently(() ->
        accountSecurity.onMfaFailure(id, identityClientId, "127.0.0.1", "concurrency-test"));
    var state = states.findById(new UserAppKey(id, apps.findByCode(code).orElseThrow().getId())).orElseThrow();
    assertEquals(5, state.getMfaAttempts());
    assertNotNull(state.getLockMfaUntil());
    assertFalse(accountSecurity.isMfaAllowed(id, identityClientId));
  }

  private void runConcurrently(Runnable failure) throws Exception {
    var pool = java.util.concurrent.Executors.newFixedThreadPool(6);
    var ready = new java.util.concurrent.CountDownLatch(6);
    var start = new java.util.concurrent.CountDownLatch(1);
    try {
      List<java.util.concurrent.Future<?>> results = new ArrayList<>();
      for (int i = 0; i < 6; i++)
        results.add(
            pool.submit(
                () -> {
                  ready.countDown();
                  try {
                    if (!start.await(10, java.util.concurrent.TimeUnit.SECONDS))
                      throw new AssertionError("barrier timeout");
                    failure.run();
                  } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException(ex);
                  }
                }));
      assertTrue(ready.await(10, java.util.concurrent.TimeUnit.SECONDS));
      start.countDown();
      for (var result : results) result.get(120, java.util.concurrent.TimeUnit.SECONDS);
    } finally {
      start.countDown();
      pool.shutdownNow();
      assertTrue(pool.awaitTermination(10, java.util.concurrent.TimeUnit.SECONDS));
    }
  }

  @BeforeEach
  void setup() throws Exception {
    if (!locks.existsById("signing_keys")) locks.save(new OperationalLock("signing_keys"));
    if (signingKeys.count() == 0)
      signingKeyService.create(
          new es.construk.authserver.data.request.KeyCreateRequest("RS256", true, true));
    org.mockito.Mockito.doAnswer(
            invocation ->
                ((java.util.function.Supplier<?>) invocation.getArgument(1)).get())
        .when(stepUp)
        .execute(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any());
    code = "IT" + UUID.randomUUID().toString().substring(0, 8);
    identityClientId = code + "-identity";
    call("POST", "/admin/superadmin/apps", Map.of("code", code, "name", "Integration app"));
    id =
        json.readTree(
                call(
                    "POST",
                    "/admin/users",
                    Map.of(
                        "username",
                        code,
                        "email",
                        code + "@example.test",
                        "requireMfa",
                        false,
                        "tempPassword",
                        "Integration123!")))
            .get("userId")
            .asText();
    call(
        "POST",
        "/admin/apps/" + code + "/clients",
        Map.of(
            "clientId", identityClientId,
            "confidential", false,
            "requirePkce", true,
            "requireMfa", false));
  }

  @Autowired es.construk.authserver.jpa.repository.AuditLogRepository firstPartyAudit;

  @Test
  void onlyTheGlobalSuperadminMarksAConfidentialClientAsOwn() throws Exception {
    String path = "/admin/superadmin/clients/" + identityClientId + "/first-party";
    assertEquals("{\"firstParty\":false}", call("GET", path, null), "off by default");
    // An application administrator cannot read or change it.
    mvc.perform(get(path).with(identity(id, "admin"))).andExpect(status().isForbidden());
    mvc.perform(
            put(path)
                .with(identity(id, "admin"))
                .contentType("application/json")
                .content("{\"firstParty\":true}"))
        .andExpect(status().isForbidden());
    // A public client never qualifies.
    mvc.perform(
            put(path)
                .with(identity(id, "superadmin"))
                .contentType("application/json")
                .content("{\"firstParty\":true}"))
        .andExpect(status().isUnprocessableEntity());
    mvc.perform(
            put(path).with(identity(id, "superadmin")).contentType("application/json").content("{}"))
        .andExpect(status().isBadRequest());
    assertFalse(clients.findById(identityClientId).orElseThrow().isFirstParty());

    String own = code + "-own";
    call(
        "POST",
        "/admin/apps/" + code + "/clients",
        Map.of(
            "clientId", own,
            "confidential", true,
            "secret", "own-" + UUID.randomUUID(),
            "requirePkce", true,
            "requireMfa", false));
    String ownPath = "/admin/superadmin/clients/" + own + "/first-party";
    org.mockito.Mockito.clearInvocations(stepUp);
    assertEquals("{\"firstParty\":true}", call("PUT", ownPath, Map.of("firstParty", true)));
    org.mockito.Mockito.verify(stepUp)
        .execute(
            org.mockito.ArgumentMatchers.eq("CLIENT_FIRST_PARTY_SET"),
            org.mockito.ArgumentMatchers.any());
    assertTrue(clients.findById(own).orElseThrow().isFirstParty());
    assertEquals("{\"firstParty\":true}", call("GET", ownPath, null));
    assertEquals(
        1,
        firstPartyAudit.findAll().stream()
            .filter(
                a ->
                    "CLIENT_FIRST_PARTY_SET".equals(a.getAction())
                        && own.equals(a.getTargetId())
                        && "firstParty=true".equals(a.getDetails()))
            .count());
    // Repeating the same value changes nothing and writes no second record.
    call("PUT", ownPath, Map.of("firstParty", true));
    assertEquals(
        1,
        firstPartyAudit.findAll().stream()
            .filter(a -> "CLIENT_FIRST_PARTY_SET".equals(a.getAction()) && own.equals(a.getTargetId()))
            .count());
    assertEquals("{\"firstParty\":false}", call("PUT", ownPath, Map.of("firstParty", false)));
    mvc.perform(get("/admin/superadmin/clients/no-such-client/first-party").with(identity(id, "superadmin")))
        .andExpect(status().isNotFound());
  }

  @Test
  void dpopIsOffByDefaultAndSwitchedPerClientWithStepUpAndAudit() throws Exception {
    String path = "/admin/clients/" + identityClientId + "/dpop";
    assertEquals("{\"dpopBoundAccessTokens\":false}", call("GET", path, null), "off by default");
    org.mockito.Mockito.clearInvocations(stepUp);
    assertEquals(
        "{\"dpopBoundAccessTokens\":true}",
        call("PUT", path, Map.of("dpopBoundAccessTokens", true)));
    org.mockito.Mockito.verify(stepUp)
        .execute(org.mockito.ArgumentMatchers.eq("CLIENT_DPOP_SET"), org.mockito.ArgumentMatchers.any());
    assertTrue(clients.findById(identityClientId).orElseThrow().isDpopBoundAccessTokens());
    assertEquals("{\"dpopBoundAccessTokens\":true}", call("GET", path, null));
    // Same value again: nothing new is audited.
    call("PUT", path, Map.of("dpopBoundAccessTokens", true));
    assertEquals(
        1,
        firstPartyAudit.findAll().stream()
            .filter(a -> "CLIENT_DPOP_SET".equals(a.getAction()) && identityClientId.equals(a.getTargetId()))
            .count());
    assertEquals(
        "{\"dpopBoundAccessTokens\":false}",
        call("PUT", path, Map.of("dpopBoundAccessTokens", false)));
    mvc.perform(
            put(path).with(identity(id, "superadmin")).contentType("application/json").content("{}"))
        .andExpect(status().isBadRequest());
    mvc.perform(get("/admin/clients/no-such-client/dpop").with(identity(id, "superadmin")))
        .andExpect(status().isNotFound());
  }

  @Test
  void parIsOffByDefaultAndSwitchedPerClientWithStepUpAndAudit() throws Exception {
    String path = "/admin/clients/" + identityClientId + "/par";
    assertEquals(
        "{\"requirePushedAuthorizationRequests\":false}", call("GET", path, null), "off by default");
    org.mockito.Mockito.clearInvocations(stepUp);
    assertEquals(
        "{\"requirePushedAuthorizationRequests\":true}",
        call("PUT", path, Map.of("requirePushedAuthorizationRequests", true)));
    org.mockito.Mockito.verify(stepUp)
        .execute(org.mockito.ArgumentMatchers.eq("CLIENT_PAR_SET"), org.mockito.ArgumentMatchers.any());
    assertTrue(clients.findById(identityClientId).orElseThrow().isRequirePushedAuthorizationRequests());
    call("PUT", path, Map.of("requirePushedAuthorizationRequests", true));
    assertEquals(
        1,
        firstPartyAudit.findAll().stream()
            .filter(a -> "CLIENT_PAR_SET".equals(a.getAction()) && identityClientId.equals(a.getTargetId()))
            .count());
    assertEquals(
        "{\"requirePushedAuthorizationRequests\":false}",
        call("PUT", path, Map.of("requirePushedAuthorizationRequests", false)));
    mvc.perform(
            put(path).with(identity(id, "superadmin")).contentType("application/json").content("{}"))
        .andExpect(status().isBadRequest());
    mvc.perform(get("/admin/clients/no-such-client/par").with(identity(id, "superadmin")))
        .andExpect(status().isNotFound());
  }

  @Test
  void onlyTheSuperadminSwitchesTheMailedCodeAsSecondFactor() throws Exception {
    String path = "/admin/superadmin/email-mfa/overrides";
    mvc.perform(get(path).with(identity(id, "admin"))).andExpect(status().isForbidden());
    org.mockito.Mockito.clearInvocations(stepUp);
    call("PUT", path, Map.of("scope", "client", "code", identityClientId, "enabled", false));
    org.mockito.Mockito.verify(stepUp)
        .execute(org.mockito.ArgumentMatchers.eq("EMAIL_MFA_SCOPE_SET"), org.mockito.ArgumentMatchers.any());
    assertTrue(call("GET", path, null).contains("\"code\":\"" + identityClientId + "\""));
    mvc.perform(
            delete(path)
                .param("scope", "client")
                .param("code", identityClientId)
                .with(identity(id, "superadmin")))
        .andExpect(status().isOk());
    assertFalse(call("GET", path, null).contains(identityClientId));
  }

  @Test
  void theLoginMethodsViewIsForSuperadminsWithStepUp() throws Exception {
    String path = "/admin/superadmin/login-methods";
    mvc.perform(get(path).param("scope", "global").with(identity(id, "admin")))
        .andExpect(status().isForbidden());
    var view = json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null));
    assertTrue(view.at("/effective/methods/PASSWORD").asBoolean());
    assertEquals("PASSWORD", view.at("/effective/defaultMethod").asText());

    org.mockito.Mockito.clearInvocations(stepUp);
    var changed =
        json.readTree(
            call(
                "PUT",
                path + "?scope=client&code=" + identityClientId,
                Map.of("methods", Map.of("EMAIL_CODE", true), "defaultMethod", "EMAIL_CODE")));
    org.mockito.Mockito.verify(stepUp)
        .execute(org.mockito.ArgumentMatchers.eq("LOGIN_METHODS_SET"), org.mockito.ArgumentMatchers.any());
    assertEquals("EMAIL_CODE", changed.at("/effective/defaultMethod").asText());
    assertEquals("CLIENT", changed.at("/effective/defaultSource").asText());

    // A client left with no way in is refused.
    mvc.perform(
            put(path)
                .param("scope", "client")
                .param("code", identityClientId)
                .contentType("application/json")
                .content(
                    json.writeValueAsString(
                        Map.of(
                            "methods",
                            Map.of("PASSWORD", false, "PASSKEY", false, "EMAIL_CODE", false))))
                .with(identity(id, "superadmin")))
        .andExpect(status().isBadRequest());

    mvc.perform(
            delete(path)
                .param("scope", "client")
                .param("code", identityClientId)
                .with(identity(id, "superadmin")))
        .andExpect(status().isOk());
    org.mockito.Mockito.verify(stepUp)
        .execute(org.mockito.ArgumentMatchers.eq("LOGIN_METHODS_CLEARED"), org.mockito.ArgumentMatchers.any());
    assertEquals(
        "PASSWORD",
        json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null))
            .at("/effective/defaultMethod")
            .asText());
  }

  @Test
  void theMfaPolicyIsOnePlacePerScopeAndRole() throws Exception {
    String path = "/admin/superadmin/mfa-policy";
    mvc.perform(get(path).param("scope", "global").with(identity(id, "admin")))
        .andExpect(status().isForbidden());
    var view =
        json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null));
    assertFalse(view.at("/effective/requireMfa").asBoolean());
    assertEquals(1, view.at("/effective/minLevel").asInt());
    assertFalse(view.at("/effective/methods/PUSH").asBoolean(), "needs a provider");
    assertEquals("UNAVAILABLE", view.at("/effective/methodSources/SMS_CODE").asText());

    org.mockito.Mockito.clearInvocations(stepUp);
    var changed =
        json.readTree(
            call(
                "PUT",
                path + "?scope=client&code=" + identityClientId,
                Map.of(
                    "requireMfa", true,
                    "methods", Map.of("EMAIL_CODE", false, "COORDINATE_CARD", false),
                    "minLevel", 2)));
    org.mockito.Mockito.verify(stepUp)
        .execute(org.mockito.ArgumentMatchers.eq("MFA_POLICY_SET"), org.mockito.ArgumentMatchers.any());
    assertTrue(changed.at("/effective/requireMfa").asBoolean());
    assertEquals("CLIENT", changed.at("/effective/requireSource").asText());
    assertEquals(
        "[\"TOTP\",\"WEBAUTHN_PLATFORM\",\"WEBAUTHN_KEY\"]",
        changed.at("/effective/allowed").toString());
    // The limits view and the old columns tell the same story (rollback keeps working).
    assertTrue(
        json.readTree(call("GET", "/admin/superadmin/clients/" + identityClientId + "/security-policy", null))
            .at("/effective/requireMfa")
            .asBoolean());
    assertTrue(clients.findById(identityClientId).orElseThrow().isRequireMfa());
    // An old client update (SDK, configuration import) with a blank method keeps the method list.
    call("PUT", "/admin/clients/" + identityClientId, Map.of("mfaMethod", ""));
    assertFalse(
        json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null))
            .at("/effective/methods/EMAIL_CODE")
            .asBoolean());
    assertFalse(
        json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null))
            .at("/own/methods/COORDINATE_CARD")
            .asBoolean(true));
    // Nor can the old fields loosen a policy set in the MFA view.
    call("PUT", "/admin/clients/" + identityClientId, Map.of("requireMfa", false, "mfaMethod", "EMAIL_CODE"));
    var kept = json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null));
    assertTrue(kept.at("/effective/requireMfa").asBoolean());
    assertFalse(kept.at("/effective/methods/EMAIL_CODE").asBoolean());

    // Settings nobody could meet are refused.
    for (var impossible :
        List.<Map<String, Object>>of(
            Map.of("minLevel", 3, "methods", Map.of("WEBAUTHN_PLATFORM", false, "WEBAUTHN_KEY", false)),
            Map.of("factors", 3, "minLevel", 2),
            Map.of("methods", Map.of("PUSH", true)),
            Map.of("minLevel", 4)))
      mvc.perform(
              put(path)
                  .param("scope", "client")
                  .param("code", identityClientId)
                  .with(identity(id, "superadmin"))
                  .contentType("application/json")
                  .content(json.writeValueAsString(impossible)))
          .andExpect(status().isBadRequest());

    mvc.perform(
            delete(path)
                .param("scope", "client")
                .param("code", identityClientId)
                .with(identity(id, "superadmin")))
        .andExpect(status().isOk());
    var cleared = json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null));
    assertFalse(cleared.at("/effective/requireMfa").asBoolean());
    assertEquals("GLOBAL", cleared.at("/effective/methodSources/EMAIL_CODE").asText());
    assertFalse(clients.findById(identityClientId).orElseThrow().isRequireMfa());

    // The application's limits API still carries «Exigir MFA» and lands in the MFA policy.
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/security-policy",
        Map.of(
            "maxPwdAttempts", 5, "maxMfaAttempts", 5, "pwdMaxAgeDays", 0,
            "lockPwdMinutes", 15, "lockMfaMinutes", 15, "requireMfa", true));
    var app = json.readTree(call("GET", path + "?scope=app&code=" + code, null));
    assertTrue(app.at("/own/requireMfa").asBoolean());
    var inherited = json.readTree(call("GET", path + "?scope=client&code=" + identityClientId, null));
    assertEquals("APP", inherited.at("/effective/requireSource").asText());

    // Roles only tighten; unknown roles are refused.
    // Two factors of level 3 cannot be met (both kinds of passkey are one method): refused.
    mvc.perform(
            put(path + "/roles/superadmin")
                .with(identity(id, "superadmin"))
                .contentType("application/json")
                .content("{\"minLevel\":3,\"factors\":2}"))
        .andExpect(status().isBadRequest());
    // Accounts of other tests may hold the role without a passkey: the change is accepted for them.
    var roles =
        json.readTree(
            call("PUT", path + "/roles/superadmin?acceptAffected=100000", Map.of("minLevel", 3)));
    assertEquals(3, roles.get(0).at("/own/minLevel").asInt());
    mvc.perform(
            put(path + "/roles/nobody")
                .with(identity(id, "superadmin"))
                .contentType("application/json")
                .content("{\"minLevel\":2}"))
        .andExpect(status().isBadRequest());
    call("PUT", path + "/roles/superadmin", Map.of());
    assertTrue(json.readTree(call("GET", path + "/roles", null)).get(0).at("/own/minLevel").isNull());
    assertEquals(7, json.readTree(call("GET", path + "?scope=global", null)).get("catalog").size());
  }

  @Test
  void aStricterMfaPolicyShowsAndGuardsTheAccountsItLeavesOut() throws Exception {
    String path = "/admin/superadmin/mfa-policy";
    String scoped = "?scope=client&code=" + identityClientId;
    // Another person who uses this application and only has the mailed code.
    String other =
        json.readTree(
                call(
                    "POST",
                    "/admin/users",
                    Map.of(
                        "username", code + "b",
                        "email", code + "b@example.test",
                        "requireMfa", false,
                        "tempPassword", "Integration123!")))
            .get("userId")
            .asText();
    long appId = apps.findByCode(code).orElseThrow().getId();
    states.save(UserAppState.builder().id(new UserAppKey(other, appId)).build());
    var strict = Map.of("requireMfa", true, "methods", Map.of("EMAIL_CODE", false));

    var preview = json.readTree(call("POST", path + "/impact" + scoped, strict));
    assertEquals(1, preview.get("affected").asInt());
    assertEquals(other, preview.at("/accounts/0/userId").asText());
    assertEquals(code + "b", preview.at("/accounts/0/username").asText());
    assertEquals(identityClientId, preview.at("/accounts/0/clients/0").asText());
    assertTrue(preview.at("/accounts/0/methods").toString().contains("TOTP"));
    assertTrue(preview.at("/accounts/0/recoveryCode").asBoolean(), "single factor of level 1");
    assertFalse(preview.get("includesYou").asBoolean());
    // A preview saves nothing.
    assertFalse(
        json.readTree(call("GET", path + scoped, null)).at("/effective/requireMfa").asBoolean());

    // Saving without accepting them, or accepting fewer (an old preview), is refused unchanged.
    for (String accept : new String[] {null, "0"}) {
      var request =
          put(path)
              .param("scope", "client")
              .param("code", identityClientId)
              .with(identity(id, "superadmin"))
              .contentType("application/json")
              .content(json.writeValueAsString(strict));
      if (accept != null) request.param("acceptAffected", accept);
      var refused =
          json.readTree(
              mvc.perform(request)
                  .andExpect(status().isConflict())
                  .andReturn()
                  .getResponse()
                  .getContentAsString());
      assertEquals("mfa_policy_affects_accounts", refused.get("error").asText());
      assertEquals(other, refused.at("/impact/accounts/0/userId").asText());
    }
    assertFalse(clients.findById(identityClientId).orElseThrow().isRequireMfa());

    // Accepting that number saves it and leaves a record without names.
    call("PUT", path + scoped + "&acceptAffected=1", strict);
    assertTrue(clients.findById(identityClientId).orElseThrow().isRequireMfa());
    assertTrue(
        firstPartyAudit.findAll().stream()
            .anyMatch(
                a ->
                    "MFA_POLICY_ACCOUNTS_AFFECTED".equals(a.getAction())
                        && ("client:" + identityClientId).equals(a.getTargetId())
                        && "accounts=1 accepted=1".equals(a.getDetails())));
    // Someone already left out is not counted again, but is reported.
    var further =
        json.readTree(
            call(
                "POST",
                path + "/impact" + scoped,
                Map.of(
                    "requireMfa", true,
                    "methods", Map.of("EMAIL_CODE", false, "COORDINATE_CARD", false))));
    assertEquals(0, further.get("affected").asInt());
    assertEquals(1, further.get("alreadyBlocked").asInt());
    // Loosening affects nobody; the inheritance preview also works.
    assertEquals(
        0,
        json.readTree(call("POST", path + "/impact" + scoped + "&clear=true", null))
            .get("affected")
            .asInt());
    call("DELETE", path + scoped, null);

    // A stricter application may not leave a client below it with nothing it can accept.
    call(
        "PUT",
        path + scoped,
        Map.of("methods", Map.of("WEBAUTHN_PLATFORM", false, "WEBAUTHN_KEY", false)));
    for (var change :
        List.of(
            put(path).param("scope", "app").param("code", code).content("{\"minLevel\":3}"),
            put(path + "/roles/admin").content("{\"minLevel\":3}"))) {
      String message =
          mvc.perform(change.with(identity(id, "superadmin")).contentType("application/json"))
              .andExpect(status().isBadRequest())
              .andReturn()
              .getResponse()
              .getErrorMessage();
      assertTrue(message.contains(identityClientId), message);
    }
    assertTrue(json.readTree(call("GET", path + "/roles", null)).get(1).at("/own/minLevel").isNull());
    call("DELETE", path + scoped, null);

    // The old client fields tighten too: measured, and refused without the list to accept.
    states.save(UserAppState.builder().id(new UserAppKey(id, appId)).build());
    mvc.perform(
            put("/admin/clients/" + identityClientId)
                .with(identity(id, "superadmin"))
                .contentType("application/json")
                .content("{\"requireMfa\":true,\"mfaMethod\":\"COORDINATE_CARD\"}"))
        .andExpect(status().isConflict());
    assertFalse(clients.findById(identityClientId).orElseThrow().isRequireMfa());
    // A person's own «exigir MFA» counts as in a real sign-in: the mailed code going away
    // leaves that account out although the client itself asks for nothing.
    var demanding = users.findById(other).orElseThrow();
    demanding.setRequireMfa(true);
    users.save(demanding);
    var personal =
        json.readTree(
            call("POST", path + "/impact" + scoped, Map.of("methods", Map.of("EMAIL_CODE", false))));
    assertEquals(1, personal.get("affected").asInt());
    assertEquals(other, personal.at("/accounts/0/userId").asText());
    demanding.setRequireMfa(false);
    users.save(demanding);

    // Your own account in an application (not the portal) is listed and can be accepted…
    String app = "?scope=app&code=" + code;
    var listed = json.readTree(call("POST", path + "/impact" + app, Map.of("minLevel", 2)));
    assertTrue(listed.get("includesYou").asBoolean());
    assertFalse(listed.get("locksYouOut").asBoolean(), "the portal is out of this change's reach");
    assertTrue(listed.at("/accounts/0/you").asBoolean(), "yourself first");
    call("PUT", path + app + "&acceptAffected=2", Map.of("minLevel", 2));
    call("DELETE", path + app, null);
    // …but a role demand reaches every sign-in, the portal too: refused whatever is accepted.
    var manager = new AppAdminUser();
    var ownApp = apps.findByCode(code).orElseThrow();
    manager.setId(new AppAdminUserId(ownApp.getId(), id));
    manager.setApp(ownApp);
    manager.setUser(users.findById(id).orElseThrow());
    managers.save(manager);
    var self =
        json.readTree(
            mvc.perform(
                    put(path + "/roles/app-admin")
                        .param("acceptAffected", "100000")
                        .with(identity(id, "superadmin"))
                        .contentType("application/json")
                        .content("{\"minLevel\":2}"))
                .andExpect(status().isConflict())
                .andReturn()
                .getResponse()
                .getContentAsString());
    assertEquals("mfa_policy_locks_you_out", self.get("error").asText());
    assertTrue(json.readTree(call("GET", path + "/roles", null)).get(2).at("/own/minLevel").isNull());
  }

  @Test
  void groupRoleAndAttributeChangesRequireRecentAuthentication() throws Exception {
    String groupId =
        json.readTree(
                call(
                    "POST",
                    "/admin/groups",
                    Map.of(
                        "slug", "g" + UUID.randomUUID().toString().substring(0, 8),
                        "name", "Privileged group")))
            .get("id")
            .asText();
    String path = "/admin/groups/" + groupId;
    long attributeId =
        json.readTree(
                call(
                    "POST",
                    "/admin/apps/" + code + "/attributes",
                    Map.of("key", "group_access", "label", "Group access", "type", "STRING")))
            .get("id")
            .asLong();
    call("POST", "/admin/superadmin/apps/" + code + "/roles", Map.of("name", "reader"));
    call("POST", path + "/members", Map.of("username", code));
    call("POST", path + "/roles", Map.of("appCode", code, "name", "reader"));

    org.mockito.Mockito.doThrow(
            new es.construk.authserver.exception.IdentityReauthenticationRequiredException())
        .when(stepUp)
        .execute(
            org.mockito.ArgumentMatchers.argThat(action -> action.startsWith("GROUP_")),
            org.mockito.ArgumentMatchers.any());

    for (var change :
        List.<Object[]>of(
            new Object[] {HttpMethod.POST, path + "/roles", Map.of("appCode", code, "name", "reader")},
            new Object[] {HttpMethod.DELETE, path + "/roles/" + code + "/reader", null},
            new Object[] {HttpMethod.PUT, path + "/attributes/" + attributeId, Map.of("value", "admin")})) {
      HttpMethod method = (HttpMethod) change[0];
      String target = (String) change[1];
      Object body = change[2];
      var request = request(method, target).with(identity(id, "superadmin"));
      if (body != null)
        request.contentType("application/json").content(json.writeValueAsString(body));
      mvc.perform(request)
          .andExpect(status().isForbidden())
          .andExpect(jsonPath("$.error").value("reauthentication_required"));
    }

    org.mockito.Mockito.doAnswer(
            invocation -> ((java.util.function.Supplier<?>) invocation.getArgument(1)).get())
        .when(stepUp)
        .execute(
            org.mockito.ArgumentMatchers.argThat(action -> action.startsWith("GROUP_")),
            org.mockito.ArgumentMatchers.any());
    call("PUT", path + "/attributes/" + attributeId, Map.of("value", "admin"));
    var detail = json.readTree(call("GET", path, null));
    assertEquals("admin", detail.get("attributes").get(0).get("value").asText());
    assertEquals(1, detail.get("roles").size());
  }

  @Test
  void appAdminCannotReadGlobalUserDirectoryButKeepsScopedAccess() throws Exception {
    String foreignApp = code + "FOREIGN";
    call("POST", "/admin/superadmin/apps", Map.of("code", foreignApp, "name", "Foreign app"));
    String foreignUserId =
        json.readTree(
                call(
                    "POST",
                    "/admin/users",
                    Map.of(
                        "username", foreignApp,
                        "email", foreignApp + "@example.test",
                        "tempPassword", "Integration123!")))
            .get("userId")
            .asText();
    call("POST", "/admin/superadmin/apps/" + foreignApp + "/roles", Map.of("name", "reader"));
    call(
        "PUT",
        "/admin/apps/" + foreignApp + "/users/" + foreignUserId + "/roles",
        Map.of("roles", List.of("reader")));

    var ownApp = apps.findByCode(code).orElseThrow();
    var manager = new AppAdminUser();
    manager.setId(new AppAdminUserId(ownApp.getId(), id));
    manager.setApp(ownApp);
    manager.setUser(users.findById(id).orElseThrow());
    managers.save(manager);

    for (String path :
        List.of(
            "/admin/users",
            "/admin/users/page?q=" + foreignApp,
            "/admin/users/" + foreignUserId)) {
      mvc.perform(get(path).with(identity(id, "admin"))).andExpect(status().isForbidden());
      mvc.perform(get(path).with(identity(id, "superadmin"))).andExpect(status().isOk());
    }
    mvc.perform(get("/admin/apps/" + code + "/users").with(identity(id, "admin")))
        .andExpect(status().isOk());
    mvc.perform(get("/admin/apps/" + foreignApp + "/users").with(identity(id, "admin")))
        .andExpect(status().isForbidden());
    mvc.perform(get("/admin/users/" + id + "/attributes").with(identity(id, "admin")))
        .andExpect(status().isOk());

    String lookup = "/admin/apps/" + code + "/users/lookup";
    for (String identifier :
        List.of(foreignApp + "@example.test", foreignApp.toUpperCase() + "@EXAMPLE.TEST", foreignApp)) {
      mvc.perform(lookupRequest(lookup, identifier))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.userId").value(foreignUserId))
          .andExpect(jsonPath("$.roles").isEmpty());
    }
    mvc.perform(lookupRequest(lookup, foreignApp.substring(0, 4))).andExpect(status().isNotFound());
    mvc.perform(lookupRequest(lookup, "  ")).andExpect(status().isBadRequest());
    mvc.perform(lookupRequest(lookup, "x".repeat(255))).andExpect(status().isBadRequest());
    mvc.perform(lookupRequest("/admin/apps/" + foreignApp + "/users/lookup", foreignApp))
        .andExpect(status().isForbidden());
  }

  private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder lookupRequest(
      String path, String identifier) throws Exception {
    return request(HttpMethod.POST, path)
        .with(identity(id, "admin"))
        .contentType("application/json")
        .content(json.writeValueAsString(Map.of("identifier", identifier)));
  }

  private void rejectedGroupChange(HttpMethod method, String path, Object body) throws Exception {
    var request = request(method, path).with(identity(id, "superadmin"));
    if (body != null)
      request.contentType("application/json").content(json.writeValueAsString(body));
    mvc.perform(request)
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.error").value("reauthentication_required"));
  }

  RequestPostProcessor identity(String user, String role) {
    return opaqueToken()
        .attributes(
            a -> {
              a.put("sub", user);
              a.put("aud", "GLOBAL_ADMIN");
              a.put("client_id", identityClientId);
            })
        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_" + role));
  }

  String call(String method, String path, Object body) throws Exception {
    var request =
        request(HttpMethod.valueOf(method), path)
            .with(identity(id == null ? "bootstrap" : id, "superadmin"));
    if (body != null)
      request.contentType("application/json").content(json.writeValueAsString(body));
    return mvc.perform(request)
        .andExpect(status().isOk())
        .andReturn()
        .getResponse()
        .getContentAsString();
  }

  @Test
  void groupMemberAndRoleMutationsRequireStepUp() throws Exception {
    org.mockito.Mockito.doReturn(true)
        .when(endpointPolicy)
        .allows(
            org.mockito.ArgumentMatchers.eq("GLOBAL_ADMIN"),
            org.mockito.ArgumentMatchers.argThat(
                request -> request.getRequestURI().startsWith("/admin/groups")),
            org.mockito.ArgumentMatchers.any());
    String groupId =
        json.readTree(
                call(
                    "POST",
                    "/admin/groups",
                    Map.of(
                        "slug", "g" + UUID.randomUUID().toString().substring(0, 8),
                        "name", "Privileged group")))
            .get("id")
            .asText();
    String path = "/admin/groups/" + groupId;
    String otherUsername = "member" + UUID.randomUUID().toString().substring(0, 8);
    String otherUserId =
        json.readTree(
                call(
                    "POST",
                    "/admin/users",
                    Map.of(
                        "username", otherUsername,
                        "email", otherUsername + "@example.test",
                        "tempPassword", "Integration123!")))
            .get("userId")
            .asText();
    call("POST", "/admin/superadmin/apps/" + code + "/roles", Map.of("name", "reader"));
    call("POST", "/admin/superadmin/apps/" + code + "/roles", Map.of("name", "writer"));
    call("POST", path + "/members", Map.of("username", code));
    call("POST", path + "/roles", Map.of("appCode", code, "name", "reader"));

    org.mockito.Mockito.doThrow(
            new es.construk.authserver.exception.IdentityReauthenticationRequiredException())
        .when(stepUp)
        .execute(
            org.mockito.ArgumentMatchers.argThat(action -> action.startsWith("GROUP_")),
            org.mockito.ArgumentMatchers.any());
    rejectedGroupChange(HttpMethod.POST, path + "/members", Map.of("username", otherUsername));
    rejectedGroupChange(HttpMethod.DELETE, path + "/members/" + id, null);
    rejectedGroupChange(
        HttpMethod.POST, path + "/roles", Map.of("appCode", code, "name", "writer"));
    rejectedGroupChange(HttpMethod.DELETE, path + "/roles/" + code + "/reader", null);
    rejectedGroupChange(
        HttpMethod.PUT, path + "/members/" + id + "/admin", Map.of("admin", true));
    rejectedGroupChange(HttpMethod.PUT, path, Map.of("enabled", false));
    rejectedGroupChange(HttpMethod.DELETE, path, null);

    var retained = json.readTree(call("GET", path, null));
    assertTrue(retained.get("enabled").asBoolean());
    assertEquals(1, retained.get("members").size());
    assertEquals(id, retained.get("members").get(0).get("userId").asText());
    assertFalse(retained.get("members").get(0).get("groupAdmin").asBoolean());
    assertEquals(1, retained.get("roles").size());
    assertEquals("reader", retained.get("roles").get(0).get("name").asText());

    org.mockito.Mockito.doAnswer(
            invocation -> ((java.util.function.Supplier<?>) invocation.getArgument(1)).get())
        .when(stepUp)
        .execute(
            org.mockito.ArgumentMatchers.argThat(action -> action.startsWith("GROUP_")),
            org.mockito.ArgumentMatchers.any());
    call("POST", path + "/members", Map.of("username", otherUsername));
    call("DELETE", path + "/members/" + id, null);
    call("POST", path + "/roles", Map.of("appCode", code, "name", "writer"));
    call("DELETE", path + "/roles/" + code + "/reader", null);
    call("PUT", path + "/members/" + otherUserId + "/admin", Map.of("admin", true));
    call("PUT", path, Map.of("enabled", false));
    var updated = json.readTree(call("GET", path, null));
    assertFalse(updated.get("enabled").asBoolean());
    assertEquals(1, updated.get("members").size());
    assertEquals(otherUserId, updated.get("members").get(0).get("userId").asText());
    assertTrue(updated.get("members").get(0).get("groupAdmin").asBoolean());
    assertEquals(1, updated.get("roles").size());
    assertEquals("writer", updated.get("roles").get(0).get("name").asText());
    call("DELETE", path, null);
    mvc.perform(get(path).with(identity(id, "superadmin"))).andExpect(status().isNotFound());
  }


  @Test
  void groupsAndInvitationsAreReachableThroughTheAdminChain() throws Exception {
    // These routes are not in the static matchers of SecurityConfig: without an explicit rule the
    // default-deny endpoint policy answered 403 even to a superadmin.
    call("GET", "/admin/groups", null);
    call("GET", "/admin/invitations", null);
    mvc.perform(
            get("/admin/groups")
                .with(
                    opaqueToken()
                        .attributes(
                            a -> {
                              a.put("sub", "plain-user");
                              a.put("aud", "GLOBAL_ADMIN");
                            })
                        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_user"))))
        .andExpect(status().isForbidden());
  }

  @Test
  void applicationClientAndRoleCrudUsesRealPersistence() throws Exception {
    call("GET", "/admin/apps", null);
    call("GET", "/admin/apps/" + code, null);
    call(
        "PUT",
        "/admin/superadmin/apps/" + code,
        Map.of("name", "Updated", "description", "Changed"));
    String cid = code + "-client";
    call(
        "POST",
        "/admin/apps/" + code + "/clients",
        Map.of(
            "clientId",
            cid,
            "confidential",
            false,
            "requirePkce",
            true,
            "requireMfa",
            false,
            "redirectUris",
            List.of("https://client.test/callback"),
            "postLogoutRedirectUris",
            List.of("https://client.test/logout"),
            "scopes",
            List.of("openid"),
            "grantTypes",
            List.of("authorization_code")));
    call("GET", "/admin/apps/" + code + "/clients", null);
    call("GET", "/admin/clients/" + cid, null);
    call("PUT", "/admin/clients/" + cid, Map.of("accessTokenTtl", 60));
    assertEquals(60, clients.findById(cid).orElseThrow().getAccessTokenTtl());
    call("POST", "/admin/superadmin/apps/" + code + "/roles", Map.of("name", "reader"));
    call("GET", "/admin/apps/" + code + "/roles", null);
    call("PUT", "/admin/superadmin/apps/" + code + "/roles/reader", Map.of("name", "writer"));
    call("DELETE", "/admin/superadmin/apps/" + code + "/roles/writer", null);
    call("DELETE", "/admin/superadmin/clients/" + cid, null);
    assertFalse(clients.existsById(cid));
    call("DELETE", "/admin/superadmin/clients/" + identityClientId, null);
    call("DELETE", "/admin/superadmin/apps/" + code, null);
    assertTrue(apps.findByCode(code).isEmpty());
  }

  @Test
  void delegatedAppAdminCannotOverwriteForeignClientThroughWhitespaceAlias() throws Exception {
    String foreignAppCode = code + "V";
    String foreignClientId = "foreign-" + code;
    String foreignRedirect = "https://foreign.example/callback";
    call(
        "POST",
        "/admin/superadmin/apps",
        Map.of("code", foreignAppCode, "name", "Foreign app"));
    call(
        "POST",
        "/admin/apps/" + foreignAppCode + "/clients",
        Map.of(
            "clientId",
            foreignClientId,
            "confidential",
            false,
            "requirePkce",
            true,
            "requireMfa",
            false,
            "redirectUris",
            List.of(foreignRedirect)));

    var ownApp = apps.findByCode(code).orElseThrow();
    var manager = new AppAdminUser();
    manager.setId(new AppAdminUserId(ownApp.getId(), id));
    manager.setApp(ownApp);
    manager.setUser(users.findById(id).orElseThrow());
    managers.save(manager);
    var original = clients.findById(foreignClientId).orElseThrow();
    String originalSecretHash = original.getClientSecretHash();

    mvc.perform(
            post("/admin/apps/" + code + "/clients")
                .with(identity(id, "admin"))
                .contentType("application/json")
                .content(
                    json.writeValueAsString(
                        Map.of(
                            "clientId", " " + foreignClientId + " ",
                            "secret", "attacker-controlled-secret",
                            "confidential", true,
                            "requirePkce", true,
                            "requireMfa", false))))
        .andExpect(status().isConflict());

    assertEquals(
        originalSecretHash,
        clients.findById(foreignClientId).orElseThrow().getClientSecretHash());
    var retained = json.readTree(call("GET", "/admin/clients/" + foreignClientId, null));
    assertEquals(foreignAppCode, retained.get("appCode").asText());
    assertEquals(foreignRedirect, retained.get("redirectUris").get(0).asText());
  }


  @Test
  void administrativeSecurityMutationsRequireRecentAuthentication() throws Exception {
    org.mockito.Mockito.doThrow(
            new es.construk.authserver.exception.IdentityReauthenticationRequiredException())
        .when(stepUp)
        .execute(
            org.mockito.ArgumentMatchers.argThat(action ->
                action.startsWith("ENDPOINT_POLICY_") || action.equals("CLIENT_AUDIENCES_SET")
                    || action.equals("ADMIN_PASSWORD_CHANGE") || action.equals("ADMIN_USER_PROVISION")),
            org.mockito.ArgumentMatchers.any());
    String app = "/admin/apps/" + code;
    String elevated = "/admin/superadmin/apps/" + code;
    for (String prefix : List.of(app, elevated)) {
      String client = prefix + "/clients/" + identityClientId;
      rejectedGroupChange(HttpMethod.PUT, client + "/audience", Map.of("audienceId", 1));
      rejectedGroupChange(HttpMethod.PUT, client + "/audiences", Map.of("audienceIds", List.of(1)));
    }
    String policy = elevated + "/audiences/1/endpoint-policies";
    var definition = Map.of("httpMethod", "GET", "pathPattern", "/api/**");
    rejectedGroupChange(HttpMethod.POST, policy, definition);
    rejectedGroupChange(HttpMethod.PUT, policy + "/1", definition);
    rejectedGroupChange(HttpMethod.DELETE, policy + "/1", null);
    rejectedGroupChange(
        HttpMethod.PUT, elevated + "/endpoint-policies/1/roles", Map.of("roles", List.of("reader")));
    rejectedGroupChange(
        HttpMethod.POST, app + "/users/" + id + "/password", Map.of("password", "Fixture123!"));
    rejectedGroupChange(
        HttpMethod.POST, app + "/users",
        Map.of("sub", id, "username", code, "tempPassword", "Fixture123!"));
  }

  @Test
  void audiencePolicyAndClientAssignmentLifecycle() throws Exception {
    String cid = code + "-client";
    call(
        "POST",
        "/admin/apps/" + code + "/clients",
        Map.of("clientId", cid, "confidential", false, "requirePkce", true, "requireMfa", false));
    String aud =
        json.readTree(
                call(
                    "POST",
                    "/admin/superadmin/apps/" + code + "/audiences",
                    Map.of("aud", code + "-aud")))
            .get("id")
            .asText();
    String base = "/admin/superadmin/apps/" + code + "/audiences/" + aud;
    call("GET", "/admin/apps/" + code + "/audiences", null);
    call("PUT", base, Map.of("aud", code + "-aud", "description", "Resource"));
    String policy =
        json.readTree(
                call(
                    "POST",
                    base + "/endpoint-policies",
                    Map.of("httpMethod", "GET", "pathPattern", "/api/**")))
            .get("id")
            .asText();
    call("GET", "/admin/apps/" + code + "/audiences/" + aud + "/endpoint-policies", null);
    call(
        "PUT",
        base + "/endpoint-policies/" + policy,
        Map.of("httpMethod", "POST", "pathPattern", "/api/**", "enabled", false));
    call("POST", "/admin/superadmin/apps/" + code + "/roles", Map.of("name", "reader"));
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/endpoint-policies/" + policy + "/roles",
        Map.of("roles", List.of("reader")));
    String assignment = "/admin/apps/" + code + "/clients/" + cid;
    mvc.perform(get(assignment + "/audience").with(identity(id, "superadmin")))
        .andExpect(status().isNoContent());
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/clients/" + cid + "/audience",
        Map.of("audienceId", Long.valueOf(aud)));
    call("GET", assignment + "/audience", null);
    call("GET", assignment + "/audiences", null);
    call("PUT", assignment + "/audience", Map.of("audienceId", Long.valueOf(aud)));
    call("PUT", assignment + "/audiences", Map.of("audienceIds", List.of(Long.valueOf(aud))));
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/clients/" + cid + "/audiences",
        Map.of("audienceIds", List.of()));
    mvc.perform(
            put(assignment + "/audience")
                .with(identity(id, "superadmin"))
                .contentType("application/json")
                .content("{}"))
        .andExpect(status().isNoContent());
    mvc.perform(
            put("/admin/superadmin/apps/" + code + "/clients/" + cid + "/audience")
                .with(identity(id, "superadmin"))
                .contentType("application/json")
                .content("{}"))
        .andExpect(status().isNoContent());
    call("DELETE", base + "/endpoint-policies/" + policy, null);
    call("DELETE", base, null);
  }

  @Test
  void userAdministrationAndOwnerIsolation() throws Exception {
    call("GET", "/admin/me", null);
    call("GET", "/admin/users", null);
    call("GET", "/admin/users/page?q=" + code, null);
    call("GET", "/admin/users/" + id, null);
    mvc.perform(
            put("/admin/users/" + id)
                .with(
                    opaqueToken()
                        .attributes(
                            a -> {
                              a.put("sub", "admin-fixture");
                              a.put("aud", "GLOBAL_ADMIN");
                            })
                        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_superadmin")))
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("email", code + "-updated@example.test"))))
        .andExpect(status().isForbidden());
    call("PUT", "/admin/users/" + id, Map.of("email", code + "@example.test"));
    call("POST", "/admin/users/" + id + "/block", null);
    assertFalse(users.findById(id).orElseThrow().isEnabled());
    call("POST", "/admin/users/" + id + "/unblock", null);
    assertTrue(users.findById(id).orElseThrow().isEnabled());
    call("POST", "/admin/superadmin/apps/" + code + "/roles", Map.of("name", "reader"));
    call(
        "PUT",
        "/admin/apps/" + code + "/users/" + id + "/roles",
        Map.of("roles", List.of("reader")));
    call("GET", "/admin/apps/" + code + "/users", null);
    call("GET", "/admin/apps/" + code + "/users/page", null);
    call("GET", "/admin/apps/" + code + "/users/" + id, null);
    call("POST", "/admin/apps/" + code + "/users/" + id + "/block", null);
    call("POST", "/admin/apps/" + code + "/users/" + id + "/unblock", null);
    call(
        "POST",
        "/admin/apps/" + code + "/users/" + id + "/password",
        Map.of("password", "ChangedPassword123!", "temporary", false));
    for (String resource : List.of("profile", "roles", "sessions", "consents")) {
      mvc.perform(get("/admin/user/" + id + "/" + resource).with(identity(id, "user")))
          .andExpect(status().isOk());
      mvc.perform(get("/admin/user/" + id + "/" + resource).with(identity("another-user", "user")))
          .andExpect(status().isForbidden());
    }
    call("DELETE", "/admin/user/" + id + "/consents/unknown-client", null);
    mvc.perform(
            post("/admin/user/" + id + "/sessions/missing/revoke")
                .with(identity("another-user", "user")))
        .andExpect(status().isForbidden());
  }

  @Test
  void administratorsAreRestrictedToAssignedApplications() throws Exception {
    var app = apps.findByCode(code).orElseThrow();
    var user = users.findById(id).orElseThrow();
    AppAdminUser manager = new AppAdminUser();
    manager.setId(new AppAdminUserId(app.getId(), id));
    manager.setApp(app);
    manager.setUser(user);
    managers.save(manager);
    for (String suffix : List.of("", "/clients", "/roles", "/audiences", "/users")) {
      mvc.perform(get("/admin/apps/" + code + suffix).with(identity(id, "admin")))
          .andExpect(status().isOk());
      mvc.perform(get("/admin/apps/" + code + suffix).with(identity("unassigned", "admin")))
          .andExpect(status().isForbidden());
      mvc.perform(get("/admin/apps/" + code + suffix).with(identity(id, "user")))
          .andExpect(status().isForbidden());
      mvc.perform(get("/admin/apps/" + code + suffix)).andExpect(status().isUnauthorized());
    }
    mvc.perform(get("/admin/apps/GLOBAL").with(identity(id, "admin")))
        .andExpect(status().isForbidden());
    mvc.perform(
            post("/admin/superadmin/apps")
                .with(identity(id, "admin"))
                .contentType("application/json")
                .content("{\"code\":\"DENIED\",\"name\":\"Denied\"}"))
        .andExpect(status().isForbidden());
    assertTrue(apps.findByCode("DENIED").isEmpty());
    mvc.perform(get("/admin/apps/" + code).header("Authorization", "Bearer invalid-token"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void coordinateCardsAndSecurityPolicyEndpointsPersistTheirChanges() throws Exception {
    String card = "/admin/superadmin/users/" + id + "/coordinate-card";
    call("GET", card + "/status", null);
    call("POST", card, null);
    mvc.perform(
            post(card)
                .with(identity(id, "superadmin"))
                .contentType("application/json")
                .content("{\"revokeSessions\":false}"))
        .andExpect(status().isConflict());
    call("GET", card + "/status", null);
    call("GET", "/admin/superadmin/coordinate-card/policy", null);
    call(
        "PUT",
        "/admin/superadmin/coordinate-card/policy",
        Map.of(
            "rowCount",
            2,
            "colCount",
            2,
            "rowLabels",
            "AB",
            "colStart",
            1,
            "valueLength",
            3,
            "alphabet",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"));
    call("GET", "/admin/superadmin/security-policy", null);
    String policy = "/admin/superadmin/apps/" + code + "/security-policy";
    call("GET", policy, null);
    call(
        "PUT",
        policy,
        Map.of(
            "maxPwdAttempts",
            3,
            "maxMfaAttempts",
            3,
            "pwdHistorySize",
            5,
            "pwdMaxAgeDays",
            180,
            "lockPwdMinutes",
            15,
            "lockMfaMinutes",
            15));
    assertTrue(json.readTree(call("GET", policy, null)).get("hasOverride").asBoolean());
    call("DELETE", policy, null);
    assertFalse(json.readTree(call("GET", policy, null)).get("hasOverride").asBoolean());
  }

  @Test
  void sessionSecurityIsConfigurableAtGlobalApplicationAndClientLevel() throws Exception {
    String base = "/admin/superadmin/session-security";
    call("PUT", base, Map.of("maxSeconds", 43200, "idleSeconds", 900));
    assertEquals("L3", json.readTree(call("GET", base, null)).get("level").asText());
    call("PUT", base + "/apps/" + code, Map.of("maxSeconds", 86400, "idleSeconds", 1800));
    assertEquals("L2", json.readTree(call("GET", base + "/apps/" + code, null)).get("level").asText());
    call("PUT", base + "/clients/" + identityClientId, Map.of("idleSeconds", 600));
    var client = json.readTree(call("GET", base + "/clients/" + identityClientId, null));
    assertEquals("CLIENT", client.get("idleSource").asText());
    assertEquals("APP", client.get("maxSource").asText());
    assertEquals(86400, client.get("effectiveMaxSeconds").asInt());
    assertEquals(86400, client.get("enforcedMaxSeconds").asInt());
    call("PUT", base + "/clients/" + identityClientId, java.util.Collections.emptyMap());
    call("PUT", base + "/apps/" + code, java.util.Collections.emptyMap());
  }

  @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;

  @Autowired es.construk.authserver.service.AuthLoginEventService loginEvents;

  @Test
  void activityInsightsCountRealEventsAndAreSuperadminOnly() throws Exception {
    long before =
        json.readTree(call("GET", "/admin/superadmin/insights/activity?range=24h", null))
            .at("/current/passwordFailures")
            .asLong();
    loginEvents.logEvent(id, identityClientId, "PASSWORD", false, "BAD_PASSWORD", null, null);
    loginEvents.logEvent(id, identityClientId, "PASSWORD", false, "LOCKED", null, null);
    loginEvents.logEvent(id, identityClientId, "MFA", false, "MFA_CODE_MISMATCH", null, null);
    loginEvents.logSuccessLogin(id, identityClientId, null, null, null, null, "1.0");

    var activity = json.readTree(call("GET", "/admin/superadmin/insights/activity?range=24h", null));
    assertEquals(before + 2, activity.at("/current/passwordFailures").asLong());
    assertTrue(activity.at("/current/mfaFailures").asLong() >= 1);
    assertTrue(activity.at("/current/lockouts").asLong() >= 1);
    assertTrue(activity.at("/current/loginsOk").asLong() >= 1);
    assertTrue(activity.at("/current/activeUsers").asLong() >= 1);
    assertEquals("hour", activity.get("bucket").asText());
    assertTrue(activity.get("series").size() >= 24 && activity.get("series").size() <= 25);
    long seriesOk = 0;
    for (var bucket : activity.get("series")) seriesOk += bucket.get("loginsOk").asLong();
    assertEquals(activity.at("/current/loginsOk").asLong(), seriesOk);
    assertEquals("day", json.readTree(call("GET", "/admin/superadmin/insights/activity?range=7d", null)).get("bucket").asText());
    var identityClient = clients.findById(identityClientId).orElseThrow();
    var stateKey = new UserAppKey(id, identityClient.getApp().getId());
    var lockedState = states.findById(stateKey).orElseGet(() -> UserAppState.builder().id(stateKey).build());
    lockedState.setLockPwdUntil(java.time.Instant.now().plusSeconds(300));
    states.saveAndFlush(lockedState);
    boolean lockedListed = false;
    for (var item : json.readTree(call("GET", "/admin/superadmin/insights/activity", null)).get("attention"))
      if ("ACCOUNTS_LOCKED".equals(item.get("code").asText())) lockedListed = true;
    assertTrue(lockedListed, "locked accounts are flagged for attention");

    assertEquals("day", json.readTree(call("GET", "/admin/superadmin/insights/activity?range=30d", null)).get("bucket").asText());
    var now = java.sql.Timestamp.from(java.time.Instant.now());
    String deadId = java.util.UUID.randomUUID().toString();
    jdbc.update(
        "insert into identity_outbox (id, event_key, event_type, payload, erase_on_completion, status,"
            + " attempts, created_at, available_at) values (?, ?, 'TEST', '{}', false, 'DEAD', 5, ?, ?)",
        deadId, "insights-" + deadId, now, now);
    var neverSigned = signingKeyService.create(new es.construk.authserver.data.request.KeyCreateRequest("ES256", false, true));
    var retired = signingKeyService.create(new es.construk.authserver.data.request.KeyCreateRequest("ES256", false, true));
    retired.setDeactivatedAt(java.time.Instant.now().minusSeconds(86400L * 365));
    signingKeys.save(retired);
    try {
      var codes = new java.util.HashSet<String>();
      for (var item : json.readTree(call("GET", "/admin/superadmin/insights/activity", null)).get("attention"))
        codes.add(item.get("code").asText());
      assertTrue(codes.containsAll(java.util.Set.of("OUTBOX_DEAD", "ACCOUNTS_LOCKED", "KEYS_RETIRABLE")), codes.toString());
    } finally {
      jdbc.update("delete from identity_outbox where id = ?", deadId);
      signingKeys.delete(neverSigned);
      signingKeys.delete(retired);
    }

    var names = json.readTree(call("GET", "/admin/superadmin/insights/user-names?ids=" + id + ",,absent-id", null));
    assertEquals(1, names.size());
    assertTrue(names.has(id));
    mvc.perform(get("/admin/superadmin/insights/user-names?ids=" + java.util.stream.IntStream.range(0, 201).mapToObj(i -> "x" + i).collect(java.util.stream.Collectors.joining(","))).with(identity(id, "superadmin")))
        .andExpect(status().isBadRequest());
    mvc.perform(get("/admin/superadmin/insights/user-names?ids=" + id).with(identity(id, "admin")))
        .andExpect(status().isForbidden());

    var lockState = states.findById(new UserAppKey(id, apps.findByCode(code).orElseThrow().getId())).orElseThrow();
    lockState.setLockMfaUntil(java.time.Instant.now().plusSeconds(600));
    states.save(lockState);
    var blockedUser = users.findById(id).orElseThrow();
    blockedUser.setEnabled(false);
    users.save(blockedUser);
    var locks = json.readTree(call("GET", "/admin/superadmin/insights/locks", null));
    blockedUser.setEnabled(true);
    users.save(blockedUser);
    boolean mfaLockListed = false;
    for (var lock : locks.get("appLocks")) if ("MFA".equals(lock.get("kind").asText())) mfaLockListed = true;
    assertTrue(mfaLockListed);
    boolean blockedListed = false;
    for (var blocked : locks.get("blockedUsers")) if (id.equals(blocked.get("userId").asText())) blockedListed = true;
    assertTrue(blockedListed, "a blocked account is listed");
    boolean lockedUserListed = false;
    for (var lock : locks.get("appLocks"))
      if (code.equals(lock.get("appCode").asText()) && "PASSWORD".equals(lock.get("kind").asText())) lockedUserListed = true;
    assertTrue(lockedUserListed, "the locked user shows up with its application");
    assertTrue(locks.get("blockedUsers").isArray());
    var failed = json.readTree(call("GET", "/admin/superadmin/insights/failed-logins?range=7d&page=0&size=2", null));
    assertTrue(failed.get("total").asLong() >= 3);
    assertEquals(2, failed.get("items").size());
    assertTrue(failed.get("byReason").size() >= 2);
    assertEquals(2, failed.get("size").asInt());
    assertEquals(100, json.readTree(call("GET", "/admin/superadmin/insights/failed-logins?size=999", null)).get("size").asInt());
    assertEquals(0, json.readTree(call("GET", "/admin/superadmin/insights/failed-logins?page=-3", null)).get("page").asInt());
    mvc.perform(get("/admin/superadmin/insights/failed-logins?range=1y").with(identity(id, "superadmin")))
        .andExpect(status().isBadRequest());
    var logins = json.readTree(call("GET", "/admin/superadmin/insights/users/" + id + "/logins?limit=500", null));
    assertTrue(logins.isArray() && logins.size() <= 100);
    String uniq = java.util.UUID.randomUUID().toString();
    String payload = "{\"clientId\":\"" + identityClientId + "\",\"uri\":\"https://rp.test/bc\"}";
    String[][] rows = {{"DELIVERED", "1", payload}, {"PENDING", "3", payload}, {"DEAD", "8", ""}};
    for (int i = 0; i < rows.length; i++)
      jdbc.update(
          "insert into identity_outbox(id,event_key,event_type,payload,erase_on_completion,status,attempts,"
              + "created_at,available_at,last_error) values (?,?,?,?,false,?,?,now(),now(),'HTTP_503')",
          uniq.substring(0, 33) + i + "00".substring(0, 2),
          "OIDC_BACKCHANNEL_LOGOUT:" + uniq + i,
          "OIDC_BACKCHANNEL_LOGOUT",
          rows[i][2],
          rows[i][0],
          Integer.parseInt(rows[i][1]));
    var all = json.readTree(call("GET", "/admin/superadmin/insights/logout-deliveries?limit=50", null));
    assertTrue(all.get("delivered").asLong() >= 1 && all.get("retrying").asLong() >= 1 && all.get("dead").asLong() >= 1);
    var states = new java.util.HashSet<String>();
    for (var item : all.get("items")) states.add(item.get("state").asText());
    assertTrue(states.containsAll(java.util.Set.of("DELIVERED", "RETRYING", "DEAD")));
    boolean appResolved = false;
    for (var item : all.get("items"))
      if (identityClientId.equals(item.path("clientId").asText())) appResolved = !item.path("appCode").isNull();
    assertTrue(appResolved);
    var deliveries = json.readTree(call("GET", "/admin/superadmin/insights/logout-deliveries?state=DEAD&limit=0", null));
    assertTrue(deliveries.get("items").isArray());
    assertTrue(deliveries.get("delivered").asLong() >= 0 && deliveries.get("dead").asLong() >= 0);
    for (String state : new String[] {"DELIVERED", "RETRYING", "bogus"})
      assertTrue(json.readTree(call("GET", "/admin/superadmin/insights/logout-deliveries?state=" + state, null)).has("items"));
    mvc.perform(get("/admin/superadmin/insights/logout-deliveries").with(identity(id, "admin")))
        .andExpect(status().isForbidden());
    mvc.perform(post("/admin/superadmin/insights/locks/" + id + "/clear").with(identity(id, "admin")))
        .andExpect(status().isForbidden());
    mvc.perform(post("/admin/superadmin/insights/locks/" + id + "/clear").with(identity(id, "superadmin")))
        .andExpect(status().isOk());
    boolean stillLocked = false;
    for (var lock : json.readTree(call("GET", "/admin/superadmin/insights/locks", null)).get("appLocks"))
      if (id.equals(lock.get("userId").asText())) stillLocked = true;
    assertTrue(!stillLocked, "clearing removes every lock of that user");

    mvc.perform(get("/admin/superadmin/insights/activity?range=1y").with(identity(id, "superadmin")))
        .andExpect(status().isBadRequest());
    mvc.perform(get("/admin/superadmin/insights/activity").with(identity(id, "admin")))
        .andExpect(status().isForbidden());
  }

  @Test
  void auditRowsCarryTheRequestIdAndCanBeExported() throws Exception {
    String app = code + "C";
    String requestId = "it-corr-" + app;
    var created =
        mvc.perform(
                post("/admin/superadmin/apps")
                    .with(identity(id, "superadmin"))
                    .header("X-Request-Id", requestId)
                    .contentType("application/json")
                    .content(json.writeValueAsString(Map.of("code", app, "name", "Correlated"))))
            .andExpect(status().isOk())
            .andExpect(header().string("X-Request-Id", requestId))
            .andReturn();
    assertNotNull(created);
    mvc.perform(get("/admin/me").with(identity(id, "superadmin")).header("X-Request-Id", "bad\nid"))
        .andExpect(header().string("X-Request-Id", org.hamcrest.Matchers.matchesPattern("[0-9a-f-]{36}")));

    var now = java.time.Instant.now();
    var rows =
        json.readTree(
            call("GET", "/admin/superadmin/audit?from=" + now.minusSeconds(600) + "&to=" + now.plusSeconds(60) + "&limit=1000", null));
    boolean found = false;
    for (var row : rows)
      if ("CREATE_APP".equals(row.get("action").asText()) && app.equals(row.get("targetId").asText())) {
        assertEquals(requestId, row.get("requestId").asText());
        found = true;
      }
    assertTrue(found, "the creation is exported with its request id");
    assertTrue(
        jdbc.queryForObject("select count(*) from audit_log where action='AUDIT_EXPORT'", Integer.class) > 0,
        "exports are audited");
  }

  @Test
  void auditExportIsBoundedAndSuperadminOnly() throws Exception {
    var now = java.time.Instant.now();
    for (String query :
        new String[] {
          "from=" + now + "&to=" + now,
          "from=" + now.minusSeconds(60) + "&to=" + now + "&limit=1001",
          "from=" + now.minusSeconds(60) + "&to=" + now + "&limit=0"
        })
      mvc.perform(get("/admin/superadmin/audit?" + query).with(identity(id, "superadmin")))
          .andExpect(status().isBadRequest());
    mvc.perform(
            get("/admin/superadmin/audit?from=" + now.minusSeconds(60) + "&to=" + now)
                .with(identity(id, "admin")))
        .andExpect(status().isForbidden());
  }

  @Test
  void theAuditTrailIsAppendOnlyOnPostgresql() {
    Assumptions.assumeTrue(
        String.valueOf(System.getProperty("audit.jdbc.url")).startsWith("jdbc:postgresql:"),
        "the trigger lives in db/schema.sql, loaded only in the PostgreSQL run");
    assertTrue(jdbc.queryForObject("select count(*) from audit_log", Integer.class) > 0);
    assertThrows(
        org.springframework.dao.DataAccessException.class,
        () -> jdbc.update("update audit_log set actor = 'forged'"));
    assertThrows(
        org.springframework.dao.DataAccessException.class,
        () -> jdbc.update("delete from audit_log"));
  }
}
