package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.exception.RefreshTokenReuseException;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.*;
import es.construk.authserver.util.TokenDigests;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;

class SecurityFlowTest extends SecurityFlowTestSupport {
  @Test
  void mfaCancellationRequiresPostAndCsrf() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    var request =
        es.construk.authserver.data.request.AuthorizeRequest.builder()
            .responseType("code")
            .clientId(f.client().getClientId())
            .scope("openid")
            .redirectUri("https://client.test/cb")
            .state("cancel-state")
            .build();
    var flow = es.construk.authserver.web.PreAuthContext.start(session, request, "pentest");
    var other = es.construk.authserver.web.PreAuthContext.start(session, request, "pentest");
    mvc.perform(
            get("/mfa/cancel")
                .session(session)
                .param("transaction_id", flow.getTransactionId())
                .with(
                    org.springframework.security.test.web.servlet.request
                        .SecurityMockMvcRequestPostProcessors.user("pentest")))
        .andExpect(status().isMethodNotAllowed());
    mvc.perform(
            post("/mfa/cancel")
                .session(session)
                .param("transaction_id", flow.getTransactionId())
                .with(
                    org.springframework.security.test.web.servlet.request
                        .SecurityMockMvcRequestPostProcessors.user("pentest")))
        .andExpect(status().isForbidden());
    assertFalse(session.isInvalid());
    mvc.perform(
            post("/mfa/cancel")
                .session(session)
                .param("transaction_id", flow.getTransactionId())
                .with(csrf())
                .with(
                    org.springframework.security.test.web.servlet.request
                        .SecurityMockMvcRequestPostProcessors.user("pentest")))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=access_denied")));
    assertFalse(session.isInvalid());
    var selected = new org.springframework.mock.web.MockHttpServletRequest();
    selected.setSession(session);
    selected.setParameter("transaction_id", flow.getTransactionId());
    assertNull(es.construk.authserver.web.PreAuthContext.get(selected));
    selected.setParameter("transaction_id", other.getTransactionId());
    assertSame(other, es.construk.authserver.web.PreAuthContext.get(selected));
  }

  @Test
  void duplicateOAuthParametersAreRejectedBeforeCodeConsumption() throws Exception {
    var f = fixture(false);
    mvc.perform(
            post("/token")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "authorization_code", "refresh_token")
                .param("client_id", f.client().getClientId())
                .param("code", f.code())
                .param("redirect_uri", "https://client.test/cb")
                .param("code_verifier", f.verifier()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
    assertFalse(codes.findById(TokenDigests.digest(f.code())).orElseThrow().isUsed());
  }

  @Test
  void jwksNeverPublishesPrivateKeyMaterial() throws Exception {
    var response =
        mvc.perform(get("/jwks"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.keys").isArray())
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertFalse(response.contains("PRIVATE KEY"));
    for (String parameter : List.of("d", "p", "q", "dp", "dq", "qi", "k"))
      assertFalse(response.contains("\"" + parameter + "\":"), parameter);
  }

  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.ValueSource(
      strings = {"/admin/me", "/admin/users", "/admin/apps", "/admin/superadmin/keys"})
  void administrativeEndpointsRejectMissingBearer(String path) throws Exception {
    mvc.perform(get(path)).andExpect(status().isUnauthorized());
  }

  @Test
  void corsDoesNotAuthorizeAnAttackerOrigin() throws Exception {
    mvc.perform(
            options("/admin/me")
                .header("Origin", "https://attacker.test")
                .header("Access-Control-Request-Method", "GET")
                .header("Access-Control-Request-Headers", "authorization"))
        .andExpect(status().isForbidden())
        .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    mvc.perform(
            options("/admin/me")
                .header("Origin", "https://client.test")
                .header("Access-Control-Request-Method", "GET")
                .header("Access-Control-Request-Headers", "authorization"))
        .andExpect(status().isOk())
        .andExpect(header().string("Access-Control-Allow-Origin", "https://client.test"));
  }

  @Test
  void deletingClientRemovesOnlyItsCredentialsAndAudienceLinks() throws Exception {
    var removed = fixture(false);
    var kept = fixture(false);
    var removedTokens = exchange(removed);
    var keptTokens = exchange(kept);
    Audience audience = new Audience();
    audience.setApp(removed.client().getApp());
    audience.setAud("DELETE_" + UUID.randomUUID());
    audience = audiences.save(audience);
    ClientAudience link = new ClientAudience();
    link.setId(new ClientAudienceId(removed.client().getClientId(), audience.getId()));
    link.setClient(removed.client());
    link.setAudience(audience);
    clientAudiences.saveAndFlush(link);
    Consent consent = new Consent();
    consent.setUser(removed.user());
    consent.setClient(removed.client());
    consent.setScopes("openid");
    consents.saveAndFlush(consent);

    adminApps.deleteClient(removed.client().getClientId());

    assertFalse(clients.existsById(removed.client().getClientId()));
    assertTrue(
        clientAudiences.findByClientIdWithAudience(removed.client().getClientId()).isEmpty());
    assertFalse(codes.existsById(TokenDigests.digest(removed.code())));
    assertTrue(consents.findByUserUserId(removed.user().getUserId()).isEmpty());
    assertThrows(
        BadOpaqueTokenException.class,
        () -> introspector.introspect((String) removedTokens.get("access_token")));
    assertFalse(
        tokenIntrospection
            .introspect((String) removedTokens.get("refresh_token"), "refresh_token")
            .active());
    assertNotNull(introspector.introspect((String) keptTokens.get("access_token")));
    assertTrue(audiences.existsById(audience.getId()));
    assertTrue(users.existsById(removed.user().getUserId()));
  }

  @Test
  void discoveryExposesStandardOpenIdMetadata() throws Exception {
    mvc.perform(get("/.well-known/openid-configuration"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.issuer").value("https://auth.test/auth-server"))
        .andExpect(
            jsonPath("$.authorization_endpoint").value("https://auth.test/auth-server/authorize"))
        .andExpect(jsonPath("$.token_endpoint").value("https://auth.test/auth-server/token"))
        .andExpect(jsonPath("$.userinfo_endpoint").value("https://auth.test/auth-server/userinfo"))
        .andExpect(jsonPath("$.jwks_uri").value("https://auth.test/auth-server/jwks"))
        .andExpect(jsonPath("$.subject_types_supported[0]").value("public"))
        .andExpect(jsonPath("$.code_challenge_methods_supported[0]").value("S256"))
        .andExpect(jsonPath("$.end_session_endpoint").value("https://auth.test/auth-server/logout"))
        .andExpect(jsonPath("$.authorizationEndpoint").doesNotExist());
  }

  @Test
  void parallelKeyActivationLeavesExactlyOneActiveKey() throws Exception {
    var first = keyService.create(new KeyCreateRequest("RS256", true, false));
    var second = keyService.create(new KeyCreateRequest("RS256", true, false));
    var executor = Executors.newFixedThreadPool(2);
    var go = new CountDownLatch(1);
    try {
      var a =
          executor.submit(
              () -> {
                go.await();
                keyService.setActive(first.getKid());
                return true;
              });
      var b =
          executor.submit(
              () -> {
                go.await();
                keyService.setActive(second.getKid());
                return true;
              });
      go.countDown();
      assertTrue(a.get(120, TimeUnit.SECONDS));
      assertTrue(b.get(120, TimeUnit.SECONDS));
      assertEquals(1, keys.findByActiveTrue().size());
    } finally {
      executor.shutdownNow();
    }
  }

  @Test
  void existingPrivateKeysCanBeEncryptedWithoutChangingTheirPublicKey() {
    var key = keyService.create(new KeyCreateRequest("RS256", true, false));
    String publicPem = key.getPublicPem();
    key.setPrivatePem(keyEncryption.decrypt(key.getPrivatePem()));
    keys.save(key);
    assertEquals(1, keyService.encryptExistingPrivateKeys());
    var encrypted = keys.findById(key.getKid()).orElseThrow();
    assertTrue(encrypted.getPrivatePem().startsWith("enc:v2:"));
    assertEquals(publicPem, encrypted.getPublicPem());
    assertEquals(0, keyService.encryptExistingPrivateKeys());
  }

  /** OPS-03: the retirement window comes from the longest client token lifetime in the database. */
  @Test
  void retirementWindowUsesTheLongestStoredTokenLifetime() throws Exception {
    fixture(false);
    long longest = clients.maxSignedTokenLifetimeSeconds();
    assertTrue(longest > 0, "fixtures register clients with token lifetimes");
    var key = new es.construk.authserver.jpa.entity.Key();
    key.setActive(false);
    key.setDeactivatedAt(java.time.Instant.parse("2026-10-20T00:00:00Z"));
    assertEquals(
        java.time.Instant.parse("2026-10-20T00:01:00Z").plusSeconds(longest),
        keyService.retirableAt(key));
  }

  /** OPS-03: a key no configured KEK can open aborts the rewrap without touching the others. */
  @Test
  void rewrapIsAllOrNothingAndNamesTheUnreadableKey() {
    var plain = keyService.create(new KeyCreateRequest("ES256", false, true));
    plain.setPrivatePem(keyEncryption.decrypt(plain.getPrivatePem()));
    keys.save(plain);
    var foreign = keyService.create(new KeyCreateRequest("ES256", false, true));
    byte[] other = new byte[32];
    other[0] = 9;
    foreign.setPrivatePem(
        new es.construk.authserver.security.SecretEnvelope(
                java.util.Base64.getEncoder().encodeToString(other), "lost", "")
            .seal("PEM", "auth-server/signing-key/v1"));
    keys.save(foreign);
    try {
      var error =
          assertThrows(
              org.springframework.web.server.ResponseStatusException.class,
              keyService::encryptExistingPrivateKeys);
      assertEquals(409, error.getStatusCode().value());
      assertTrue(error.getReason().contains(foreign.getKid()));
      assertFalse(
          keys.findById(plain.getKid()).orElseThrow().getPrivatePem().startsWith("enc:"),
          "the failed rewrap rolled back");
    } finally {
      keys.deleteById(foreign.getKid());
      keys.deleteById(plain.getKid());
    }
  }

  @Test
  void consentRevocationInvalidatesCredentials() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    consentService.revokeConsent(f.user().getUserId(), f.client().getClientId());
    assertThrows(
        BadOpaqueTokenException.class,
        () -> introspector.introspect((String) issued.get("access_token")));
    assertThrows(
        OAuthJsonException.class,
        () ->
            tokenService.exchangeRefreshToken(
                null, (String) issued.get("refresh_token"), f.client().getClientId(), null));
  }

  @Test
  void plaintextTokenStorageIsRejectedAndDigestedCredentialsRemainCaseSensitive() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String raw = (String) issued.get("access_token");
    var token = tokens.findByAccessToken(TokenDigests.digest(raw)).orElseThrow();
    assertTrue(
        introspector.introspect(raw).getAuthorities().stream()
            .anyMatch(a -> "SCOPE_openid".equals(a.getAuthority())));
    String changed =
        raw.chars()
            .map(
                c -> Character.isUpperCase(c) ? Character.toLowerCase(c) : Character.toUpperCase(c))
            .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append)
            .toString();
    assertNotEquals(raw, changed);
    assertThrows(BadOpaqueTokenException.class, () -> introspector.introspect(changed));
    token.setAccessToken(raw);
    tokens.save(token);
    assertThrows(BadOpaqueTokenException.class, () -> introspector.introspect(raw));
  }

  @Test
  void tokenExchangeStoresDigestsAndSignedIdToken() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String access = (String) issued.get("access_token");
    var stored = tokens.findByAccessToken(TokenDigests.digest(access)).orElseThrow();
    assertNotEquals(access, stored.getAccessToken());
    assertTrue(
        introspector.introspect(access).getAuthorities().stream()
            .anyMatch(a -> "SCOPE_openid".equals(a.getAuthority())));
    assertThrows(
        BadOpaqueTokenException.class, () -> introspector.introspect(stored.getAccessToken()));
    var jwt = com.nimbusds.jwt.SignedJWT.parse((String) issued.get("id_token"));
    assertEquals("nonce", jwt.getJWTClaimsSet().getStringClaim("nonce"));
    assertNotNull(jwt.getJWTClaimsSet().getStringClaim("at_hash"));
  }

  @Test
  void refreshTokenIsNeverAnAccessToken() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String refresh = (String) issued.get("refresh_token");
    assertThrows(BadOpaqueTokenException.class, () -> introspector.introspect(refresh));
    assertTrue(tokenIntrospection.introspect(refresh, "refresh_token").active());
  }

  @Test
  void externalIntrospectionNeverActivatesRefreshTokens() throws Exception {
    var f = fixture(true);
    var issued = exchange(f);
    String basic =
        "Basic "
            + Base64.getEncoder()
                .encodeToString(
                    (f.client().getClientId() + ":client-secret").getBytes(StandardCharsets.UTF_8));
    for (String hint : List.of("access_token", "refresh_token")) {
      mvc.perform(
              post("/auth-server/introspect")
                  .contextPath("/auth-server")
                  .header("Authorization", basic)
                  .contentType("application/x-www-form-urlencoded")
                  .param("token", (String) issued.get("refresh_token"))
                  .param("token_type_hint", hint))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.active").value(false));
    }
    mvc.perform(
            post("/auth-server/introspect")
                .contextPath("/auth-server")
                .header("Authorization", basic)
                .contentType("application/x-www-form-urlencoded")
                .param("token", (String) issued.get("access_token")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(true));
  }

  @Test
  void applicationTokenCannotInheritGlobalAdminRoles() throws Exception {
    var f = fixture(false);
    App global =
        apps.findByCode("GLOBAL")
            .orElseGet(
                () -> {
                  App app = new App();
                  app.setCode("GLOBAL");
                  app.setName("Global administration");
                  return apps.save(app);
                });
    Role role =
        roles
            .findByAppCodeAndName("GLOBAL", "superadmin")
            .orElseGet(
                () -> {
                  Role r = new Role();
                  r.setName("superadmin");
                  r.setApp(global);
                  return roles.save(r);
                });
    UserRole assignment = new UserRole();
    assignment.setId(new UserRoleId(f.user().getUserId(), role.getId()));
    assignment.setUser(f.user());
    assignment.setRole(role);
    userRoles.save(assignment);
    var issued = exchange(f);
    String access = (String) issued.get("access_token");
    assertTrue(
        introspector.introspect(access).getAuthorities().stream()
            .noneMatch(a -> a.getAuthority().startsWith("ROLE_GLOBAL_")));
    mvc.perform(
            get("/auth-server/admin/me")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + access))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void refreshReuseRevocationCommitsDespiteTheError() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String refresh = (String) issued.get("refresh_token");
    var rotated = tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null);
    assertThrows(
        RefreshTokenReuseException.class,
        () -> tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null));
    assertThrows(
        BadOpaqueTokenException.class,
        () -> introspector.introspect((String) rotated.get("access_token")));
    assertTrue(
        tokens.findByRefreshToken(TokenDigests.digest(refresh)).orElseThrow().isReuseDetected());
  }

  @Test
  void rotationDoesNotExtendTheOriginalRefreshExpiry() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String refresh = (String) issued.get("refresh_token");
    var before = tokens.findByRefreshToken(TokenDigests.digest(refresh)).orElseThrow();
    var rotated = tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null);
    assertEquals(
        before.getRefreshExpiresAt(),
        tokens
            .findByRefreshToken(TokenDigests.digest((String) rotated.get("refresh_token")))
            .orElseThrow()
            .getRefreshExpiresAt());
  }

  @Test
  void parallelCodeExchangeIssuesOnlyOneTokenPair() throws Exception {
    var f = fixture(false);
    var executor = Executors.newFixedThreadPool(2);
    var ready = new CountDownLatch(2);
    var go = new CountDownLatch(1);
    try {
      Callable<Boolean> attempt =
          () -> {
            ready.countDown();
            assertTrue(go.await(10, TimeUnit.SECONDS));
            try {
              exchange(f);
              return true;
            } catch (OAuthJsonException expected) {
              return false;
            }
          };
      var a = executor.submit(attempt);
      var b = executor.submit(attempt);
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      go.countDown();
      assertNotEquals(a.get(120, TimeUnit.SECONDS), b.get(120, TimeUnit.SECONDS));
      assertEquals(1, tokens.findByUser_UserId(f.user().getUserId()).size());
    } finally {
      executor.shutdownNow();
    }
  }

  @Test
  void wrongPkceAndDisabledUserCannotExchangeCode() throws Exception {
    var f = fixture(false);
    assertThrows(
        OAuthJsonException.class,
        () ->
            tokenService.exchangeCodeForTokens(
                null,
                f.code(),
                "https://client.test/cb",
                f.client().getClientId(),
                null,
                "b".repeat(43)));
    assertFalse(codes.findById(TokenDigests.digest(f.code())).orElseThrow().isUsed());
    f.user().setEnabled(false);
    users.save(f.user());
    assertThrows(OAuthJsonException.class, () -> exchange(f));
  }

  @Test
  void passwordChangeRevokesIssuedTokensAndPendingCodes() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    assertTrue(
        userService.changePassword(
            f.user().getUserId(),
            f.client().getClientId(),
            "TestPassword123!",
            "NewTestPassword456!"));
    assertThrows(
        BadOpaqueTokenException.class,
        () -> introspector.introspect((String) issued.get("access_token")));
    assertTrue(codes.findById(TokenDigests.digest(f.code())).orElseThrow().isUsed());
  }

  @Test
  void tokenEndpointSupportsClientSecretBasic() throws Exception {
    var f = fixture(true);
    String header =
        "Basic "
            + Base64.getEncoder()
                .encodeToString(
                    (f.client().getClientId() + ":client-secret").getBytes(StandardCharsets.UTF_8));
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .header("Authorization", header)
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "authorization_code")
                .param("code", f.code())
                .param("redirect_uri", "https://client.test/cb")
                .param("code_verifier", f.verifier()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.access_token").isString())
        .andExpect(header().string("Cache-Control", "no-store"));
  }

  @Test
  void untrustedPromptNoneDoesNotRedirect() throws Exception {
    var f = fixture(false);
    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("prompt", "none")
                .param("client_id", f.client().getClientId())
                .param("redirect_uri", "https://evil.test"))
        .andExpect(status().isBadRequest())
        .andExpect(header().doesNotExist("Location"));
  }

  @Test
  void publicClientsCannotIntrospectAndInvalidClientsCannotRevokeUnknownTokens() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    mvc.perform(
            post("/auth-server/introspect")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("client_id", f.client().getClientId())
                .param("token", (String) issued.get("access_token")))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            post("/auth-server/revoke")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("token", randomCredential()))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void loginAndConsentCompleteTheAuthorizationFlow() throws Exception {
    var f = fixture(false);
    var start =
        mvc.perform(
                get("/auth-server/authorize")
                    .contextPath("/auth-server")
                    .queryParam("response_type", "code")
                    .queryParam("client_id", f.client().getClientId())
                    .queryParam("redirect_uri", "https://client.test/cb")
                    .queryParam("scope", "openid profile")
                    .queryParam("state", "state & #")
                    .queryParam("nonce", "nonce")
                    .queryParam(
                        "code_challenge",
                        codes
                            .findById(TokenDigests.digest(f.code()))
                            .orElseThrow()
                            .getCodeChallenge())
                    .queryParam("code_challenge_method", "S256"))
            .andExpect(status().isFound())
            .andReturn();
    var session = (MockHttpSession) start.getRequest().getSession(false);
    String loginPage = start.getResponse().getRedirectedUrl();
    assertNotNull(transactionId(loginPage));
    var logged =
        mvc.perform(loginFor(f, session, loginPage)).andExpect(status().isFound()).andReturn();
    String target = logged.getResponse().getRedirectedUrl();
    assertTrue(target.contains("/authorize"), target);
    mvc.perform(get(java.net.URI.create(target)).contextPath("/auth-server").session(session))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string(
                    "Location",
                    org.hamcrest.Matchers.startsWith("/auth-server/consent?transaction_id=")));
    var consent =
        mvc.perform(
                post("/auth-server/consent/decide")
                    .contextPath("/auth-server")
                    .session(session)
                    .with(csrf())
                    .param("decision", "accept")
                    .param("transaction_id", transactionId(target)))
            .andExpect(status().isFound())
            .andReturn();
    String back = consent.getResponse().getRedirectedUrl();
    // Spring MVC prefixes context-relative redirect views.
    var response =
        mvc.perform(get(java.net.URI.create(back)).contextPath("/auth-server").session(session))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse();
    assertTrue(response.getRedirectedUrl().startsWith("https://client.test/cb?code="));
    assertTrue(response.getRedirectedUrl().contains("state=state%20%26%20%23"));
  }

  @Test
  void csrfAndSecurityHeadersProtectTheLoginPage() throws Exception {
    mvc.perform(
            post("/auth-server/login")
                .contextPath("/auth-server")
                .param("username", "nobody")
                .param("password", "bad"))
        .andExpect(status().isForbidden());
    mvc.perform(get("/auth-server/login.html").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(header().string("Referrer-Policy", "strict-origin"))
        .andExpect(
            header()
                .string(
                    "Content-Security-Policy",
                    org.hamcrest.Matchers.containsString("script-src 'self'")));
    mvc.perform(get("/auth-server/login.html").contextPath("/auth-server"))
        .andExpect(
            header()
                .string(
                    "Content-Security-Policy",
                    org.hamcrest.Matchers.containsString("form-action 'self' https://client.test")))
        .andExpect(
            header()
                .string(
                    "Content-Security-Policy",
                    org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("*"))));
  }

  @Test
  void logoutRequiresConfirmationAndCsrf() throws Exception {
    var f = fixture(false);
    ClientPostLogoutRedirectUri uri = new ClientPostLogoutRedirectUri();
    uri.setClient(f.client());
    uri.setUri("https://client.test/logout");
    f.client().getPostLogoutRedirectUris().add(uri);
    clients.save(f.client());
    var session = new MockHttpSession();
    session.setAttribute("test", true);
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("client_id", f.client().getClientId())
                .param("post_logout_redirect_uri", uri.getUri()))
        .andExpect(status().isOk());
    assertFalse(session.isInvalid());
    mvc.perform(
            post("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("client_id", f.client().getClientId())
                .param("post_logout_redirect_uri", uri.getUri()))
        .andExpect(status().isForbidden());
    mvc.perform(
            post("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .with(csrf())
                .param("client_id", f.client().getClientId())
                .param("post_logout_redirect_uri", uri.getUri())
                .param("state", "a & b"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrl("https://client.test/logout?state=a%20%26%20b"));
    assertTrue(session.isInvalid());
  }

  @Test
  void basicApiRejectsCrossSiteRequestsAndFormWrites() throws Exception {
    mvc.perform(
            get("/auth-server/audiences/GLOBAL_ADMIN/endpoint-policies")
                .contextPath("/auth-server")
                .header("Sec-Fetch-Site", "cross-site"))
        .andExpect(status().isForbidden());
    mvc.perform(
            post("/auth-server/provision/apps/GLOBAL/users")
                .contextPath("/auth-server")
                .contentType("text/plain")
                .content("{}"))
        .andExpect(status().isUnsupportedMediaType());
  }
}
