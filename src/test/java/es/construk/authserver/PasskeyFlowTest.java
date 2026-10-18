package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.config.PasskeyProperties;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.*;
import es.construk.authserver.web.*;
import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import tools.jackson.databind.ObjectMapper;

class PasskeyFlowTest extends BrowserSessionTestSupport {
  @Autowired PasskeyService passkeys;
  @Autowired PasskeyProperties settings;
  @Autowired PasskeyCredentialRepository credentials;
  @Autowired AuthorizationGrantRepository nativeGrants;
  @Autowired PasskeyChallengeRepository ceremonies;
  @Autowired ObjectMapper json;

  record Setup(Fixture f, MockHttpSession browser, PasskeyTestAuthenticator authenticator) {}

  @BeforeEach
  void enabled() {
    settings.setEnabled(true);
    settings.setRpId("auth.test");
    settings.setOrigins(Set.of("https://auth.test"));
    settings.setMinimumIntervalSeconds(1);
    settings.setSsoLifetimeSeconds(300);
    settings.setMaxCredentials(10);
    settings.setLoginRequiresUv(true);
  }

  @AfterEach
  void reset() {
    settings.setEnabled(false);
    settings.setSsoLifetimeSeconds(300);
    settings.setMaxCredentials(10);
    settings.setLoginRequiresUv(true);
  }

  Setup setup() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    webCode(f, browser, true);
    return new Setup(f, browser, new PasskeyTestAuthenticator());
  }

  PasskeyService.Context ctx(Setup s) {
    var e = AuthenticationEvidence.get(s.browser());
    String op = opSessions.current(s.browser(), s.f().user().getUserId(), e);
    return new PasskeyService.Context(
        s.f().user().getUserId(), op, s.browser().getId(), "management", null, e);
  }

  void budget(Setup s) {
    jdbc.update(
        "update oidc_user set passkey_requested_at=null where user_id=?", s.f().user().getUserId());
  }

  PasskeyService.Options registration(Setup s, boolean enforce) {
    budget(s);
    return passkeys.beginRegistration(ctx(s), "Llave de prueba", enforce);
  }

  Setup enrolled(boolean enforce) throws Exception {
    var s = setup();
    var options = registration(s, enforce);
    assertTrue(
        passkeys.finishRegistration(
            ctx(s), options.ceremonyId(), s.authenticator().registration(options.publicKey())));
    return s;
  }

  String startLogin(Setup s) throws Exception {
    var f = s.f();
    String location =
        mvc.perform(authorize(f, s.browser(), "login"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    location =
        mvc.perform(loginFor(f, s.browser(), location))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    location =
        mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(s.browser()))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(location.contains("/mfa"), location);
    return transactionId(location);
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> httpOptions(Setup s, String tx) throws Exception {
    budget(s);
    var response =
        mvc.perform(
                post("/auth-server/mfa/passkey/options")
                    .contextPath("/auth-server")
                    .session(s.browser())
                    .with(csrf())
                    .param("transaction_id", tx)
                    .contentType("application/json")
                    .content("{}"))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    return json.readValue(response, Map.class);
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> complete(Setup s, long count) throws Exception {
    String tx = startLogin(s);
    var options = httpOptions(s, tx);
    var wire = s.authenticator().assertion((Map<String, Object>) options.get("publicKey"), count);
    var response =
        mvc.perform(
                post("/auth-server/mfa/passkey/verify")
                    .contextPath("/auth-server")
                    .session(s.browser())
                    .with(csrf())
                    .param("transaction_id", tx)
                    .contentType("application/json")
                    .content(
                        json.writeValueAsString(
                            Map.of("ceremonyId", options.get("ceremonyId"), "credential", wire))))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String location = (String) json.readValue(response, Map.class).get("continue");
    location =
        mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(s.browser()))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    if (location.contains("/consent"))
      location =
          mvc.perform(
                  post("/auth-server/consent/decide")
                      .contextPath("/auth-server")
                      .session(s.browser())
                      .with(csrf())
                      .param("transaction_id", transactionId(location))
                      .param("decision", "accept"))
              .andExpect(status().isFound())
              .andReturn()
              .getResponse()
              .getRedirectedUrl();
    if (!location.startsWith("https://client.test/"))
      location =
          mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(s.browser()))
              .andExpect(status().isFound())
              .andReturn()
              .getResponse()
              .getRedirectedUrl();
    var code =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("code");
    assertNotNull(code, location);
    return redeem(s.f(), code);
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void registrationLoginSsoAndRefreshRetainRealEvidence(AccessTokenFormat format) throws Exception {
    var s = enrolled(true);
    s.f().client().setAccessTokenFormat(format);
    clients.save(s.f().client());
    var issued = complete(s, 1);
    assertTrue(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    var e = AuthenticationEvidence.get(s.browser());
    assertTrue(e.methods().contains("urn:construk:amr:webauthn"));
    assertTrue(e.factorProof().getUv());
    var original = e.factorProof().getVerifiedAt();
    var refreshed = refresh(s.f(), issued);
    String grantId =
        jdbc.queryForObject(
            "select grant_id from oidc_token_family where id=?", String.class, family(refreshed));
    var persisted = nativeGrants.findById(grantId).orElseThrow().getFactorProof().getVerifiedAt();
    // Both SQL schemas retain microseconds; compare Instants, never a JVM-local Timestamp.
    assertTrue(
        java.time.Duration.between(original, persisted)
                .abs()
                .compareTo(java.time.Duration.ofNanos(1000))
            <= 0);
    assertTrue(passkeys.reusable(s.f().user().getUserId(), s.f().client().getClientId(), e));
    mvc.perform(authorize(s.f(), s.browser(), "none"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrlPattern("https://client.test/cb?code=*"));
    settings.setLoginRequiresUv(false);
    assertFalse(passkeys.reusable(s.f().user().getUserId(), s.f().client().getClientId(), e));
    mvc.perform(authorize(s.f(), s.browser(), "none"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrlPattern("https://client.test/cb?error=interaction_required*"));
    settings.setLoginRequiresUv(true);
    complete(s, 2);
    mvc.perform(authorize(s.f(), s.browser(), "none").param("max_age", "0"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrlPattern("https://client.test/cb?error=login_required*"));
  }

  @Test
  void disabledSsoStillAllowsAFreshCeremonyButNeverSilentReuse() throws Exception {
    settings.setSsoLifetimeSeconds(0);
    var s = enrolled(true);
    assertNotNull(complete(s, 1).get("access_token"));
    mvc.perform(authorize(s.f(), s.browser(), "none"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrlPattern("https://client.test/cb?error=interaction_required*"));
  }

  @Test
  void registrationHttpIsCsrfProtectedAndRevokesTheCurrentBrowser() throws Exception {
    var s = setup();
    var body = json.writeValueAsString(Map.of("label", "Equipo", "enforce", true));
    mvc.perform(
            post("/auth-server/passkeys/register/options")
                .contextPath("/auth-server")
                .session(s.browser())
                .contentType("application/json")
                .content(body))
        .andExpect(status().isForbidden());
    var options = registration(s, true);
    var wire = s.authenticator().registration(options.publicKey());
    mvc.perform(
            post("/auth-server/passkeys/register/verify")
                .contextPath("/auth-server")
                .session(s.browser())
                .with(csrf())
                .contentType("application/json")
                .content(
                    json.writeValueAsString(
                        Map.of("ceremonyId", options.ceremonyId(), "credential", wire))))
        .andExpect(status().isOk());
    assertNull(AuthenticationEvidence.get(s.browser()));
    assertNull(s.browser().getAttribute("SPRING_SECURITY_CONTEXT"));
    assertEquals(
        1,
        credentials
            .findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(
                s.f().user().getUserId(), "auth.test")
            .size());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "expired",
        "browser",
        "transaction",
        "purpose",
        "epoch",
        "policy",
        "reauthenticated",
        "consumed",
        "foreign",
        "missing",
        "bad-id"
      })
  void ceremonyContextCannotBeReplayedOrMoved(String mutation) throws Exception {
    var s = setup();
    var cctx = ctx(s);
    var options = registration(s, false);
    String wire = s.authenticator().registration(options.publicKey());
    var c = ceremonies.findById(options.ceremonyId()).orElseThrow();
    String id = c.getId();
    switch (mutation) {
      case "expired" -> c.setExpiresAt(Instant.now().minusSeconds(1));
      case "browser" -> c.setBrowserHash("wrong");
      case "transaction" -> c.setTransactionId("other");
      case "purpose" -> c.setPurpose("AUTHENTICATE");
      case "epoch" -> c.setSecurityEpoch(999);
      case "policy" -> c.setPolicy("other");
      case "reauthenticated" -> c.setPrimaryMillis(0);
      case "consumed" -> c.setConsumedAt(Instant.now());
      case "foreign" -> c.setUserId(fixture(false).user().getUserId());
      case "missing" -> id = UUID.randomUUID().toString();
      case "bad-id" -> id = "invalid";
    }
    ceremonies.save(c);
    assertFalse(passkeys.finishRegistration(cctx, id, wire));
    assertTrue(
        credentials
            .findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(
                s.f().user().getUserId(), "auth.test")
            .isEmpty());
  }

  @Test
  void malformedRegistrationCommitsItsFiveAttemptBudget() throws Exception {
    var s = setup();
    var context = ctx(s);
    var options = registration(s, false);
    for (int i = 0; i < 6; i++)
      assertFalse(passkeys.finishRegistration(context, options.ceremonyId(), "{}"));
    var c = ceremonies.findById(options.ceremonyId()).orElseThrow();
    assertEquals(5, c.getAttempts());
    assertNotNull(c.getConsumedAt());
  }

  @Test
  void resendAndParallelConsumptionHaveASingleWinner() throws Exception {
    var s = setup();
    var context = ctx(s);
    var a = registration(s, false);
    var next = registration(s, false);
    assertFalse(
        passkeys.finishRegistration(
            context, a.ceremonyId(), s.authenticator().registration(a.publicKey())));
    var wire = s.authenticator().registration(next.publicKey());
    var pool = Executors.newFixedThreadPool(2);
    try {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<Boolean>>();
      for (int i = 0; i < 2; i++)
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return passkeys.finishRegistration(context, next.ceremonyId(), wire);
                }));
      start.countDown();
      int winners = 0;
      for (var f : tasks) {
        try {
          if (f.get()) winners++;
        } catch (ExecutionException failure) {
          assertInstanceOf(
              org.springframework.web.server.ResponseStatusException.class, failure.getCause());
        }
      }
      assertEquals(1, winners);
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void enrollmentLimitsAndRecentProofAreEnforced() throws Exception {
    var s = setup();
    var c = ctx(s);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.beginRegistration(c, " ", false));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.beginRegistration(c, "x\n", false));
    registration(s, false);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.beginRegistration(c, "Equipo", false));
    var old =
        new AuthenticationEvidence(
            Instant.now().minusSeconds(301), List.of("pwd"), c.evidence().securityEpoch());
    var stale =
        new PasskeyService.Context(
            c.userId(), c.opId(), c.browserId(), c.transactionId(), null, old);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.beginRegistration(stale, "Equipo", false));
    settings.setEnabled(false);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class, () -> passkeys.list(c));
  }

  @Test
  void extraCredentialAndRemovalRequireRecentOwnedMfaAndUseCommonRevocation() throws Exception {
    var s = enrolled(true);
    var issued = complete(s, 1);
    budget(s);
    var second = new PasskeyTestAuthenticator();
    var options = passkeys.beginRegistration(ctx(s), "Segunda llave", false);
    assertTrue(
        passkeys.finishRegistration(
            ctx(s), options.ceremonyId(), second.registration(options.publicKey())));
    assertFalse(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    complete(s, 2);
    var all = passkeys.list(ctx(s));
    assertEquals(2, all.size());
    var other =
        all.stream().filter(k -> k.label().equals("Segunda llave")).findFirst().orElseThrow();
    passkeys.remove(ctx(s), other.id());
    complete(s, 3);
    var remaining = passkeys.list(ctx(s));
    assertEquals(1, remaining.size());
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.remove(ctx(s), remaining.getFirst().id()));
  }

  @Test
  void backupAndLegacyCodeCannotBypassPasskeyPolicy() throws Exception {
    var s = enrolled(true);
    String tx = startLogin(s);
    mvc.perform(
            post("/auth-server/mfa/verify")
                .contextPath("/auth-server")
                .session(s.browser())
                .with(csrf())
                .param("transaction_id", tx)
                .param("code", "123456"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrlPattern("/auth-server/mfa?transaction_id=*"));
    mvc.perform(
            post("/auth-server/mfa/recovery/verify")
                .contextPath("/auth-server")
                .session(s.browser())
                .with(csrf())
                .param("transaction_id", tx)
                .param("code", "backup")
                .contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrlPattern("/auth-server/mfa?transaction_id=*"));
    mvc.perform(
            post("/auth-server/mfa/resend")
                .contextPath("/auth-server")
                .session(s.browser())
                .with(csrf())
                .param("transaction_id", tx))
        .andExpect(status().isConflict());
  }

  @Test
  void synchronizedKeysSupportZeroCountersAndMutableBackupState() throws Exception {
    var s = setup();
    s.authenticator().flags = 29;
    var r = registration(s, false);
    assertTrue(
        passkeys.finishRegistration(
            ctx(s), r.ceremonyId(), s.authenticator().registration(r.publicKey())));
    webCode(s.f(), s.browser(), true);
    var context = ctx(s);
    budget(s);
    var a = passkeys.beginAuthentication(context);
    assertNotNull(
        passkeys.finishAuthentication(
            context, a.ceremonyId(), s.authenticator().assertion(a.publicKey(), 0)));
    s.authenticator().flags = 13;
    budget(s);
    var next = passkeys.beginAuthentication(context);
    assertNotNull(
        passkeys.finishAuthentication(
            context, next.ceremonyId(), s.authenticator().assertion(next.publicKey(), 0)));
    var saved =
        credentials
            .findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(context.userId(), "auth.test")
            .getFirst();
    assertTrue(saved.isBackupEligible());
    assertFalse(saved.isBackupState());
    assertEquals(0, saved.getSignCount());
    saved.setSignCount(5);
    credentials.save(saved);
    budget(s);
    var bad = passkeys.beginAuthentication(context);
    assertNull(
        passkeys.finishAuthentication(
            context, bad.ceremonyId(), s.authenticator().assertion(bad.publicKey(), 4)));
    assertEquals(5, credentials.findById(saved.getId()).orElseThrow().getSignCount());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "null",
        "empty",
        "malformed",
        "large",
        "origin",
        "unknown-id",
        "foreign",
        "revoked",
        "rp",
        "handle",
        "corrupt-key",
        "null-key",
        "empty-key"
      })
  void authenticationRejectsUntrustedDataWithoutMutatingCredentialState(String variant)
      throws Exception {
    var s = enrolled(false);
    webCode(s.f(), s.browser(), true);
    var context = ctx(s);
    budget(s);
    var options = passkeys.beginAuthentication(context);
    var stored =
        credentials
            .findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(context.userId(), "auth.test")
            .getFirst();
    if (variant.equals("origin")) s.authenticator().origin = "https://evil.test";
    if (variant.equals("handle"))
      s.authenticator().handle =
          Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
    String wire = s.authenticator().assertion(options.publicKey(), 1);
    switch (variant) {
      case "null" -> wire = null;
      case "empty" -> wire = "{}";
      case "malformed" -> wire = "invalid";
      case "large" -> wire = "x".repeat(65537);
      case "unknown-id" -> {
        var other = new PasskeyTestAuthenticator();
        other.handle = s.authenticator().handle;
        wire = other.assertion(options.publicKey(), 1);
      }
      case "foreign" -> stored.setUserId(fixture(false).user().getUserId());
      case "revoked" -> stored.setRevokedAt(Instant.now());
      case "rp" -> stored.setRpId("other.test");
      case "corrupt-key" -> stored.setPublicKeyData(new byte[] {0});
      case "null-key" -> stored.setPublicKeyData(new byte[] {(byte) 0xf6});
      case "empty-key" -> stored.setPublicKeyData(new byte[] {(byte) 0xa0});
    }
    credentials.save(stored);
    assertNull(passkeys.finishAuthentication(context, options.ceremonyId(), wire));
    assertEquals(0, credentials.findById(stored.getId()).orElseThrow().getSignCount());
    assertEquals(1, ceremonies.findById(options.ceremonyId()).orElseThrow().getAttempts());
  }

  @Test
  void parallelAssertionsOnlyConsumeOnceAndReusePreservesTheCounter() throws Exception {
    var s = enrolled(false);
    webCode(s.f(), s.browser(), true);
    var context = ctx(s);
    budget(s);
    var options = passkeys.beginAuthentication(context);
    String wire = s.authenticator().assertion(options.publicKey(), 1);
    var pool = Executors.newFixedThreadPool(2);
    try {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<FactorProof>>();
      for (int i = 0; i < 2; i++)
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return passkeys.finishAuthentication(context, options.ceremonyId(), wire);
                }));
      start.countDown();
      int winners = 0;
      for (var t : tasks) if (t.get() != null) winners++;
      assertEquals(1, winners);
    } finally {
      pool.shutdownNow();
    }
    assertNull(passkeys.finishAuthentication(context, options.ceremonyId(), wire));
    assertEquals(
        1,
        credentials
            .findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(context.userId(), "auth.test")
            .getFirst()
            .getSignCount());
  }

  @Test
  void managementAssertionDoesNotBypassFreshPrimaryAuthenticationAndCannotRemoveOthers()
      throws Exception {
    var s = enrolled(false);
    webCode(s.f(), s.browser(), true);
    var context = ctx(s);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.beginRegistration(context, "Extra", false));
    budget(s);
    var options = passkeys.beginAuthentication(context);
    var proof =
        passkeys.finishAuthentication(
            context, options.ceremonyId(), s.authenticator().assertion(options.publicKey(), 1));
    assertNotNull(proof);
    AuthenticationEvidence.secondFactor(s.browser(), proof.getMethod(), proof);
    var other = enrolled(false);
    var id =
        credentials
            .findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(
                other.f().user().getUserId(), "auth.test")
            .getFirst()
            .getId();
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.remove(ctx(s), id));
    var own = passkeys.list(ctx(s)).getFirst();
    passkeys.remove(ctx(s), own.id());
    assertNotNull(credentials.findById(own.id()).orElseThrow().getRevokedAt());
  }

  PreAuthContext pending(Setup s, String tx) {
    var request = new org.springframework.mock.web.MockHttpServletRequest();
    request.setSession(s.browser());
    request.addParameter("transaction_id", tx);
    return PreAuthContext.get(request);
  }

  FactorRecoveryService.Issued backupCodes(Setup s, Map<String, Object> tokens) throws Exception {
    return json.readValue(
        mvc.perform(
                post("/admin/user/" + s.f().user().getUserId() + "/factor-recovery/codes")
                    .header("Authorization", "Bearer " + tokens.get("access_token"))
                    .contentType("application/json")
                    .content("{}"))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString(),
        FactorRecoveryService.Issued.class);
  }

  void recover(Setup s, String tx, String code, int expected) throws Exception {
    mvc.perform(
            post("/auth-server/mfa/passkey/recovery")
                .contextPath("/auth-server")
                .session(s.browser())
                .with(csrf())
                .param("transaction_id", tx)
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("code", code))))
        .andExpect(status().is(expected));
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void recoveryOnlyReplacesKeysThenRequiresNewStrongLogin(AccessTokenFormat format)
      throws Exception {
    var s = enrolled(true);
    s.f().client().setAccessTokenFormat(format);
    clients.save(s.f().client());
    adminAudience(s.f());
    var tokens = complete(s, 1);
    var backups = backupCodes(s, tokens);
    String tx = startLogin(s);
    recover(s, tx, "invalid", 400);
    recover(s, tx, backups.codes().getFirst(), 200);
    assertFalse(pending(s, tx).isMfaOk());
    assertNull(AuthenticationEvidence.get(s.browser()).factorProof());
    recover(s, tx, backups.codes().getFirst(), 400);
    for (String path : List.of("/passkeys/list", "/passkeys/authenticate/options")) {
      var req =
          path.endsWith("list")
              ? get("/auth-server" + path)
              : post("/auth-server" + path)
                  .with(csrf())
                  .contentType("application/json")
                  .content("{}");
      mvc.perform(req.contextPath("/auth-server").session(s.browser()).param("transaction_id", tx))
          .andExpect(status().isForbidden());
    }
    settings.setMaxCredentials(1);
    budget(s);
    var response =
        mvc.perform(
                post("/auth-server/passkeys/register/options")
                    .contextPath("/auth-server")
                    .session(s.browser())
                    .with(csrf())
                    .param("transaction_id", tx)
                    .contentType("application/json")
                    .content("{\"label\":\"Sustituta\",\"enforce\":false}"))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    var options = json.readValue(response, PasskeyService.Options.class);
    var replacement = new PasskeyTestAuthenticator();
    mvc.perform(
            post("/auth-server/passkeys/register/verify")
                .contextPath("/auth-server")
                .session(s.browser())
                .with(csrf())
                .param("transaction_id", tx)
                .contentType("application/json")
                .content(
                    json.writeValueAsString(
                        Map.of(
                            "ceremonyId",
                            options.ceremonyId(),
                            "credential",
                            replacement.registration(options.publicKey())))))
        .andExpect(status().isOk());
    assertNull(AuthenticationEvidence.get(s.browser()));
    assertEquals(
        1,
        credentials
            .findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(
                s.f().user().getUserId(), "auth.test")
            .size());
    assertEquals("WEBAUTHN", users.findById(s.f().user().getUserId()).orElseThrow().getMfaMethod());
    mvc.perform(
            get("/auth-server/userinfo")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + tokens.get("access_token")))
        .andExpect(status().isUnauthorized());
    assertEquals(
        0,
        jdbc.queryForObject(
            "select count(*) from oidc_factor_recovery_code where user_id=?",
            Integer.class,
            s.f().user().getUserId()));
    var recovered = new Setup(s.f(), s.browser(), replacement);
    assertNotNull(complete(recovered, 1).get("id_token"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"missing", "expired", "future", "epoch", "foreign"})
  void limitedRecoveryStampIsBoundToLiveTransactionAndEpoch(String variant) throws Exception {
    var s = enrolled(true);
    String tx = startLogin(s);
    var flow = pending(s, tx);
    flow.setPasskeyRecoveryAt(Instant.now());
    flow.setPasskeyRecoveryEpoch(AuthenticationEvidence.get(s.browser()).securityEpoch());
    switch (variant) {
      case "missing" -> flow.setPasskeyRecoveryAt(null);
      case "expired" -> flow.setPasskeyRecoveryAt(Instant.now().minusSeconds(301));
      case "future" -> flow.setPasskeyRecoveryAt(Instant.now().plusSeconds(30));
      case "epoch" -> flow.setPasskeyRecoveryEpoch(999);
      case "foreign" -> tx = UUID.randomUUID().toString();
    }
    mvc.perform(
            post("/auth-server/passkeys/register/options")
                .contextPath("/auth-server")
                .session(s.browser())
                .with(csrf())
                .param("transaction_id", tx)
                .contentType("application/json")
                .content("{\"label\":\"Forbidden\",\"enforce\":true}"))
        .andExpect(status().isUnauthorized());
  }

  @ParameterizedTest
  @ValueSource(strings = {"empty", "blank", "large", "id"})
  void invalidCredentialEnvelopeReturnsGenericErrorWithoutEcho(String variant) throws Exception {
    var s = enrolled(true);
    String tx = startLogin(s);
    String id = variant.equals("id") ? "invalid" : UUID.randomUUID().toString();
    String credential =
        switch (variant) {
          case "empty" -> "";
          case "blank" -> " ";
          case "large" -> "sensitive-fixture".repeat(5000);
          default -> "{}";
        };
    var body =
        mvc.perform(
                post("/auth-server/mfa/passkey/verify")
                    .contextPath("/auth-server")
                    .session(s.browser())
                    .with(csrf())
                    .param("transaction_id", tx)
                    .contentType("application/json")
                    .content(
                        json.writeValueAsString(
                            Map.of("ceremonyId", id, "credential", credential))))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.error").value("invalid_request"))
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertFalse(body.contains("sensitive-fixture"));
    assertNull(AuthenticationEvidence.get(s.browser()).factorProof());
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void upgradingToRequiredPasskeysInvalidatesEarlierBackupBatches(boolean enforce)
      throws Exception {
    var s = setup();
    jdbc.update(
        "insert into oidc_factor_recovery_code (id,user_id,batch_id,digest,expires_at) values"
            + " (?,?,?,?,?)",
        UUID.randomUUID().toString(),
        s.f().user().getUserId(),
        UUID.randomUUID().toString(),
        "0".repeat(64),
        java.time.LocalDateTime.ofInstant(
            Instant.now().plusSeconds(3600), java.time.ZoneOffset.UTC));
    var options = registration(s, enforce);
    assertTrue(
        passkeys.finishRegistration(
            ctx(s), options.ceremonyId(), s.authenticator().registration(options.publicKey())));
    assertEquals(
        enforce ? 0 : 1,
        jdbc.queryForObject(
            "select count(*) from oidc_factor_recovery_code where user_id=?",
            Integer.class,
            s.f().user().getUserId()));
  }
}
