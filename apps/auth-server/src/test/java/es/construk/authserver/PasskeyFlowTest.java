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
  @Autowired es.construk.authserver.security.AccountSecurityService accountSecurity;
  @Autowired UserTotpRepository totps;
  @Autowired MfaPolicyRepository mfaPolicies;
  @Autowired es.construk.authserver.security.SecretEnvelope envelope;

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
  @ValueSource(strings = {"otp", "fed"})
  @SuppressWarnings("unchecked")
  void aNonPasswordPrimaryCanProvePasskeyMfaButCannotManageCredentials(String primary)
      throws Exception {
    var s = enrolled(true);
    String tx = startLogin(s);
    // Simulate the primary event; the assertion, policy and HTTP access checks stay real.
    var previous = AuthenticationEvidence.get(s.browser());
    if (primary.equals("otp"))
      AuthenticationEvidence.emailCode(s.browser(), previous.securityEpoch(), previous.primaryClientId());
    else AuthenticationEvidence.federated(s.browser(), previous.securityEpoch(), previous.primaryClientId());
    var options = httpOptions(s, tx);
    String wire = s.authenticator().assertion((Map<String, Object>) options.get("publicKey"), 1);
    var result = mvc.perform(post("/auth-server/mfa/passkey/verify").contextPath("/auth-server")
            .session(s.browser()).with(csrf()).param("transaction_id", tx)
            .contentType("application/json")
            .content(json.writeValueAsString(Map.of("ceremonyId", options.get("ceremonyId"),
                "credential", wire))))
        .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
    String location = json.readTree(result).path("continue").asString();
    mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(s.browser()))
        .andExpect(redirectedUrlPattern("https://client.test/cb?code=*"));
    assertEquals(List.of("urn:construk:amr:webauthn"), AuthenticationEvidence.get(s.browser()).secondFactors());
    long before = ceremonies.count();
    mvc.perform(post("/auth-server/passkeys/register/options").contextPath("/auth-server")
            .session(s.browser()).with(csrf()).contentType("application/json")
            .content("{\"label\":\"Otra llave\",\"enforce\":false}"))
        .andExpect(status().isBadRequest());
    assertEquals(before, ceremonies.count(), "no management ceremony is created without password");
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  @SuppressWarnings("unchecked")
  void physicalKeyAndTotpFinishInEitherOrderAndCanBeReusedForSso(boolean webFirst)
      throws Exception {
    var s = enrolled(false);
    String uid = s.f().user().getUserId();
    var key = credentials.findByUserIdAndRevokedAtIsNull(uid).getFirst();
    key.setTransports("[\"usb\"]");
    credentials.save(key);
    String secret = es.construk.authserver.security.Totp.newSecret();
    var totp = new UserTotp();
    totp.setUserId(uid);
    totp.setSecret(envelope.seal(secret, "totp:" + uid));
    totp.setCreatedAt(Instant.now());
    totp.setConfirmedAt(Instant.now());
    totps.save(totp);
    var policy = new MfaPolicyEntity();
    policy.setScopeKey("client:" + s.f().client().getClientId());
    policy.setRequireMfa(true);
    policy.setFactors(2);
    policy.setMethodsOff("COORDINATE_CARD,WEBAUTHN_PLATFORM");
    mfaPolicies.save(policy);
    String tx = startLogin(s);
    for (boolean web : List.of(webFirst, !webFirst)) {
      mvc.perform(post("/auth-server/mfa/choose").contextPath("/auth-server")
              .session(s.browser()).with(csrf()).param("transaction_id", tx)
              .contentType("application/x-www-form-urlencoded")
              .param("method", web ? "WEBAUTHN_KEY" : "TOTP"))
          .andExpect(status().isFound());
      String location;
      if (web) {
        var options = httpOptions(s, tx);
        var wire = s.authenticator().assertion((Map<String, Object>) options.get("publicKey"), 1);
        var response = mvc.perform(post("/auth-server/mfa/passkey/verify")
                .contextPath("/auth-server").session(s.browser()).with(csrf())
                .param("transaction_id", tx).contentType("application/json")
                .content(json.writeValueAsString(Map.of("ceremonyId", options.get("ceremonyId"),
                    "credential", wire))))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        location = json.readTree(response).path("continue").asString();
      } else {
        mvc.perform(get("/auth-server/mfa").contextPath("/auth-server")
                .session(s.browser()).param("transaction_id", tx)).andExpect(status().isOk());
        location = mvc.perform(post("/auth-server/mfa/verify").contextPath("/auth-server")
                .session(s.browser()).with(csrf()).param("transaction_id", tx)
                .param("code", es.construk.authserver.security.Totp.codeAt(secret,
                    Instant.now().getEpochSecond())))
            .andExpect(status().isFound()).andReturn().getResponse().getRedirectedUrl();
      }
      String next = mvc.perform(get(URI.create(location)).contextPath("/auth-server")
              .session(s.browser())).andExpect(status().isFound())
          .andReturn().getResponse().getRedirectedUrl();
      if (web == webFirst) assertTrue(next.contains("/mfa"), next);
      else assertTrue(next.contains("code="), next);
    }
    var evidence = AuthenticationEvidence.get(s.browser());
    assertEquals(2, evidence.factorProofs().size());
    mvc.perform(authorize(s.f(), s.browser(), "none"))
        .andExpect(redirectedUrlPattern("https://client.test/cb?code=*"));
    // A pre-upgrade session retains only its latest proof: the missing one must be offered again.
    s.browser().setAttribute(AuthenticationEvidence.class.getName(),
        new AuthenticationEvidence(evidence.authenticatedAt(), evidence.methods(),
            evidence.securityEpoch(), evidence.factorProof(), evidence.primaryClientId()));
    mvc.perform(authorize(s.f(), s.browser(), "none"))
        .andExpect(redirectedUrlPattern("https://client.test/cb?error=interaction_required*"));
    var next = mvc.perform(authorize(s.f(), s.browser(), null))
        .andReturn().getResponse().getRedirectedUrl();
    mvc.perform(get("/auth-server/mfa/options").contextPath("/auth-server")
            .session(s.browser()).param("transaction_id", transactionId(next)))
        .andExpect(jsonPath("$.step").value(2))
        .andExpect(jsonPath("$.methods[*].id", org.hamcrest.Matchers.hasItem(webFirst ? "WEBAUTHN" : "TOTP")))
        .andExpect(jsonPath("$.methods[*].id", org.hamcrest.Matchers.not(
            org.hamcrest.Matchers.hasItem(webFirst ? "TOTP" : "WEBAUTHN"))));
    s.browser().setAttribute(AuthenticationEvidence.class.getName(), evidence);
    key = credentials.findById(key.getId()).orElseThrow();
    key.setRevokedAt(Instant.now());
    credentials.save(key);
    mvc.perform(authorize(s.f(), s.browser(), "none"))
        .andExpect(redirectedUrlPattern("https://client.test/cb?error=interaction_required*"));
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

  // --- Sign-in with a passkey alone ---

  String loginPage(Setup s, MockHttpSession browser) throws Exception {
    String location =
        mvc.perform(authorize(s.f(), browser, null))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(location.contains("login.html"), location);
    return transactionId(location);
  }

  org.springframework.test.web.servlet.ResultActions passwordless(
      MockHttpSession browser, String path, String tx, String body) throws Exception {
    return mvc.perform(
        post("/auth-server/login/passkey/" + path)
            .contextPath("/auth-server")
            .session(browser)
            .with(csrf())
            .param("transaction_id", tx)
            .contentType("application/json")
            .content(body));
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> passwordlessOptions(MockHttpSession browser, String tx) throws Exception {
    var body =
        passwordless(browser, "options", tx, "{}")
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    return (Map<String, Object>) json.readValue(body, Map.class).get("publicKey");
  }

  String assertionBody(Setup s, Map<String, Object> options, long count) throws Exception {
    return json.writeValueAsString(
        Map.of("credential", s.authenticator().assertion(options, count)));
  }

  @Test
  void passkeyAloneSignsInWithoutPasswordAndSkipsTheSecondFactor() throws Exception {
    settings.setPasswordless(true);
    try {
      var s = enrolled(false);
      var user = users.findById(s.f().user().getUserId()).orElseThrow();
      user.setRequireMfa(true);
      users.save(user);
      var fresh = new MockHttpSession();
      String tx = loginPage(s, fresh);
      var options = passwordlessOptions(fresh, tx);
      assertEquals("required", options.get("userVerification"));
      assertEquals(List.of(), options.get("allowCredentials"));
      String beforeAuthentication = fresh.getId();
      var response =
          passwordless(fresh, "verify", tx, assertionBody(s, options, 1))
              .andExpect(status().isOk())
              .andReturn()
              .getResponse()
              .getContentAsString();
      assertNotEquals(beforeAuthentication, fresh.getId(), "Passkey sign-in must rotate the session id");
      String next = (String) json.readValue(response, Map.class).get("continue");
      var evidence = AuthenticationEvidence.get(fresh);
      assertTrue(evidence.passkeySignIn());
      assertTrue(evidence.methods().contains("hwk"));
      assertFalse(evidence.methods().contains("pwd"));
      String location =
          mvc.perform(get(URI.create(next)).contextPath("/auth-server").session(fresh))
              .andExpect(status().isFound())
              .andReturn()
              .getResponse()
              .getRedirectedUrl();
      if (location.contains("/consent"))
        location =
            mvc.perform(
                    post("/auth-server/consent/decide")
                        .contextPath("/auth-server")
                        .session(fresh)
                        .with(csrf())
                        .param("transaction_id", transactionId(location))
                        .param("decision", "accept"))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      if (!location.startsWith("https://client.test/"))
        location =
            mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(fresh))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      assertTrue(location.startsWith("https://client.test/cb?code="), location);
    } finally {
      settings.setPasswordless(false);
    }
  }

  @Test
  void passwordlessIsOffByDefaultAndReportsItsStatus() throws Exception {
    var s = enrolled(false);
    mvc.perform(get("/auth-server/login/passkey/status").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.enabled").value(false));
    String tx = loginPage(s, new MockHttpSession());
    passwordless(new MockHttpSession(), "options", tx, "{}").andExpect(status().isUnauthorized());
    var fresh = new MockHttpSession();
    String own = loginPage(s, fresh);
    passwordless(fresh, "options", own, "{}").andExpect(status().isNotFound());
    settings.setPasswordless(true);
    try {
      // Without a sign-in in progress nothing is revealed; with one, the client's offer counts.
      mvc.perform(get("/auth-server/login/passkey/status").contextPath("/auth-server"))
          .andExpect(jsonPath("$.enabled").value(false));
      mvc.perform(
              get("/auth-server/login/passkey/status")
                  .contextPath("/auth-server")
                  .session(fresh)
                  .param("transaction_id", own))
          .andExpect(jsonPath("$.enabled").value(true));
    } finally {
      settings.setPasswordless(false);
    }
  }

  @Test
  void passwordlessChallengesAreSingleUseAndBoundToTheBrowser() throws Exception {
    settings.setPasswordless(true);
    try {
      var s = enrolled(false);
      var fresh = new MockHttpSession();
      String tx = loginPage(s, fresh);
      var options = passwordlessOptions(fresh, tx);
      // Another browser cannot spend this browser's challenge.
      var other = new MockHttpSession();
      String otherTx = loginPage(s, other);
      passwordless(other, "verify", otherTx, assertionBody(s, options, 1))
          .andExpect(status().isUnauthorized());
      // A tampered signature burns the challenge; the genuine answer afterwards fails too.
      String wire = s.authenticator().assertion(options, 1);
      String good = json.writeValueAsString(Map.of("credential", wire));
      String tampered =
          json.writeValueAsString(
              Map.of("credential", wire.replace("\"signature\":\"", "\"signature\":\"AA")));
      passwordless(fresh, "verify", tx, tampered).andExpect(status().isUnauthorized());
      passwordless(fresh, "verify", tx, good).andExpect(status().isUnauthorized());
      assertNull(AuthenticationEvidence.get(fresh));
      // A new challenge works once and cannot be replayed.
      var again = passwordlessOptions(fresh, tx);
      String ok = assertionBody(s, again, 1);
      passwordless(fresh, "verify", tx, ok).andExpect(status().isOk());
      passwordless(fresh, "verify", tx, ok).andExpect(status().isUnauthorized());
    } finally {
      settings.setPasswordless(false);
    }
  }

  @Test
  void aRevokedPasskeyOrDisabledAccountCannotSignInWithoutPassword() throws Exception {
    settings.setPasswordless(true);
    try {
      var s = enrolled(false);
      var stored =
          credentials.findAll().stream()
          .filter(c -> c.getUserId().equals(s.f().user().getUserId()))
          .findFirst()
          .orElseThrow();
      stored.setRevokedAt(Instant.now());
      stored = credentials.save(stored);
      var fresh = new MockHttpSession();
      String tx = loginPage(s, fresh);
      var options = passwordlessOptions(fresh, tx);
      passwordless(fresh, "verify", tx, assertionBody(s, options, 1))
          .andExpect(status().isUnauthorized());
      stored.setRevokedAt(null);
      credentials.save(stored);
      var user = users.findById(s.f().user().getUserId()).orElseThrow();
      user.setEnabled(false);
      users.save(user);
      var again = passwordlessOptions(fresh, tx);
      passwordless(fresh, "verify", tx, assertionBody(s, again, 1))
          .andExpect(status().isUnauthorized());
      assertNull(AuthenticationEvidence.get(fresh));
    } finally {
      settings.setPasswordless(false);
    }
  }

  @Test
  void aLockedSecondFactorOrMissingTransactionBlocksPasskeySignIn() throws Exception {
    settings.setPasswordless(true);
    try {
      var s = enrolled(false);
      mvc.perform(
              post("/auth-server/login/passkey/verify")
                  .contextPath("/auth-server")
                  .with(csrf())
                  .contentType("application/json")
                  .content("{\"credential\":\"x\"}"))
          .andExpect(status().isUnauthorized());
      var fresh = new MockHttpSession();
      String tx = loginPage(s, fresh);
      var options = passwordlessOptions(fresh, tx);
      for (int i = 0; i < 12; i++)
        accountSecurity.onMfaFailure(
            s.f().user().getUserId(), s.f().client().getClientId(), "203.0.113.9", "test");
      passwordless(fresh, "verify", tx, assertionBody(s, options, 1))
          .andExpect(status().isUnauthorized());
      assertNull(AuthenticationEvidence.get(fresh));
    } finally {
      settings.setPasswordless(false);
    }
  }

  @Test
  void passwordlessRejectsMalformedStaleOrDisabledInput() throws Exception {
    var session = new MockHttpSession();
    settings.setPasswordless(true);
    settings.setEnabled(false);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.beginLogin(session));
    settings.setEnabled(true);
    settings.setPasswordless(false);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.beginLogin(session));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> passkeys.finishLogin(session, "{}", "tx"));
    settings.setPasswordless(true);
    try {
      var s = enrolled(false);
      String challenge = (String) passkeys.beginLogin(session).get("challenge");
      String wire = s.authenticator().assertion(Map.of("rpId", "auth.test", "challenge", challenge), 1);
      assertNull(passkeys.finishLogin(new MockHttpSession(), wire, "tx"));
      var expired = new MockHttpSession();
      expired.setAttribute(
          PasskeyService.class.getName() + ".login",
          new PasskeyService.LoginChallenge(challenge, Instant.now().minusSeconds(1)));
      assertNull(passkeys.finishLogin(expired, wire, "tx"));
      for (String bad :
          new String[] {
            null,
            "x".repeat(70000),
            "not json",
            "{}",
            "{\"rawId\":\"" + "a".repeat(1400) + "\"}",
            "{\"rawId\":\"unknown\"}"
          }) {
        passkeys.beginLogin(session);
        assertNull(passkeys.finishLogin(session, bad, "tx"));
      }
      // Without user verification the assertion is refused even though the signature is valid.
      s.authenticator().flags = 1;
      var noUv = passkeys.beginLogin(session);
      assertNull(
          passkeys.finishLogin(
              session,
              s.authenticator().assertion(noUv, 1),
              "tx"));
      s.authenticator().flags = 5;
      // The genuine assertion on a fresh challenge works exactly once.
      var good = passkeys.beginLogin(session);
      assertNotNull(passkeys.finishLogin(session, s.authenticator().assertion(good, 1), "tx"));
      assertNull(passkeys.finishLogin(session, s.authenticator().assertion(good, 2), "tx"));
    } finally {
      settings.setPasswordless(false);
    }
  }

  @Test
  void aPasskeySignInOnlyStandsInForTheSecondFactorWhileItsProofHolds() throws Exception {
    settings.setPasswordless(true);
    try {
      var s = enrolled(false);
      String userId = s.f().user().getUserId();
      String credential =
          credentials.findAll().stream()
              .filter(c -> c.getUserId().equals(userId))
              .findFirst()
              .orElseThrow()
              .getId();
      String policy = settings.fingerprint();
      var now = Instant.now();
      long epoch = users.findById(userId).orElseThrow().getSecurityEpoch();
      java.util.function.BiFunction<es.construk.authserver.jpa.entity.FactorProof, Long, AuthenticationEvidence>
          evidence =
              (proof, e) ->
                  new AuthenticationEvidence(
                      proof == null ? now : proof.getVerifiedAt().minusSeconds(1),
                      List.of("hwk", "mfa", "urn:construk:amr:webauthn"),
                      e,
                      proof,
                      "client");
      java.util.function.Function<Instant, es.construk.authserver.jpa.entity.FactorProof> proof =
          at ->
              new es.construk.authserver.jpa.entity.FactorProof(
                  "urn:construk:amr:webauthn", at, credential, true, policy, "tx");
      var fresh = evidence.apply(proof.apply(now), epoch);
      assertTrue(fresh.passkeySignIn());
      assertTrue(passkeys.signInSatisfies(userId, fresh, "tx"));
      // Another transaction relies on silent reuse, which the lifetime can switch off.
      assertTrue(passkeys.signInSatisfies(userId, fresh, "other"));
      assertTrue(passkeys.signInSatisfies(userId, fresh, null));
      settings.setSsoLifetimeSeconds(0);
      assertFalse(passkeys.signInSatisfies(userId, fresh, "other"));
      assertTrue(passkeys.signInSatisfies(userId, fresh, "tx"));
      settings.setSsoLifetimeSeconds(300);
      assertFalse(passkeys.signInSatisfies(userId, null, "tx"));
      assertFalse(
          passkeys.signInSatisfies(
              userId, new AuthenticationEvidence(now, List.of("pwd"), epoch), "tx"));
      assertFalse(passkeys.signInSatisfies(userId, evidence.apply(null, epoch), "tx"));
      var noUv =
          new es.construk.authserver.jpa.entity.FactorProof(
              "urn:construk:amr:webauthn", now, credential, false, policy, "tx");
      var noTime =
          new es.construk.authserver.jpa.entity.FactorProof(
              "urn:construk:amr:webauthn", null, credential, true, policy, "tx");
      assertFalse(
          new AuthenticationEvidence(now, List.of("hwk"), epoch, noTime, "client")
              .passkeySignIn());
      assertFalse(evidence.apply(noUv, epoch).passkeySignIn());
      assertTrue(
          new AuthenticationEvidence(now, List.of("hwk"), epoch, proof.apply(now), "client")
              .passkeySignIn());
      assertFalse(
          new AuthenticationEvidence(
                  now.plusSeconds(60), List.of("hwk"), epoch, proof.apply(now), "client")
              .passkeySignIn());
      assertFalse(passkeys.signInSatisfies(userId, evidence.apply(proof.apply(now.minusSeconds(600)), epoch), "tx"));
      assertFalse(passkeys.signInSatisfies(userId, evidence.apply(proof.apply(now.plusSeconds(600)), epoch), "tx"));
      assertFalse(passkeys.signInSatisfies(userId, evidence.apply(proof.apply(now), epoch + 1), "tx"));
      assertFalse(passkeys.signInSatisfies("missing-user", fresh, "tx"));
      var otherMethod =
          new es.construk.authserver.jpa.entity.FactorProof(
              "otp", now, credential, true, policy, "tx");
      assertFalse(passkeys.signInSatisfies(userId, evidence.apply(otherMethod, epoch), "tx"));
      var otherPolicy =
          new es.construk.authserver.jpa.entity.FactorProof(
              "urn:construk:amr:webauthn", now, credential, true, "old", "tx");
      assertFalse(passkeys.signInSatisfies(userId, evidence.apply(otherPolicy, epoch), "tx"));
      var noCredential =
          new es.construk.authserver.jpa.entity.FactorProof(
              "urn:construk:amr:webauthn", now, null, true, policy, "tx");
      assertFalse(passkeys.signInSatisfies(userId, evidence.apply(noCredential, epoch), "tx"));
      var user = users.findById(userId).orElseThrow();
      user.setEnabled(false);
      users.save(user);
      assertFalse(passkeys.signInSatisfies(userId, fresh, "tx"));
      user.setEnabled(true);
      users.save(user);
      settings.setPasswordless(false);
      assertFalse(passkeys.signInSatisfies(userId, fresh, "tx"));
    } finally {
      settings.setPasswordless(false);
      settings.setSsoLifetimeSeconds(300);
    }
  }
}
