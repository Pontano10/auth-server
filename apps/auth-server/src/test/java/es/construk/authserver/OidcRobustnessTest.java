package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.jpa.entity.UserAppKey;
import es.construk.authserver.jpa.entity.UserAppState;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.util.TokenDigests;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Regression tests for the protocol and client-binding findings in the regression review. */
class OidcRobustnessTest extends SecurityFlowTestSupport {
  @Autowired UserAppStateRepository states;

  private int auditedPasswordFailures(String userId, String clientId) {
    return jdbc.queryForObject(
        "select count(*) from oidc_auth_login_event"
            + " where user_id = ? and client_id = ? and kind = 'PASSWORD'"
            + " and success = false and reason = 'BAD_PASSWORD'",
        Integer.class,
        userId,
        clientId);
  }

  @Test
  void portalEntryPathsResolveToIndexAndMissingAssetsKeepTheirErrorStatus() throws Exception {
    for (String path : new String[] {"/portal-admin", "/portal-admin/"}) {
      mvc.perform(get("/auth-server" + path).contextPath("/auth-server"))
          .andExpect(status().isOk())
          .andExpect(forwardedUrl("/portal-admin/index.html"));
    }
    mvc.perform(get("/auth-server/portal-admin/missing-asset.js").contextPath("/auth-server"))
        .andExpect(status().isNotFound());
  }

  @Test
  void regressionValidLoginWithRealServletPathIsControlled() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    String page = beginLogin(f, session);
    mvc.perform(loginFor(f, session, page))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("/authorize")));
    assertNotNull(session.getAttribute("SPRING_SECURITY_CONTEXT"));
  }

  @Test
  void regressionUnknownClientAndExistingUserDoNotEscapeTheLoginFilter() throws Exception {
    var f = fixture(false);
    mvc.perform(login(new MockHttpSession(), "missing-audit-client", f.user().getUsername(), "bad"))
        .andExpect(status().isFound())
        .andExpect(redirectedUrl("/auth-server/login.html?error=session"));
  }

  @Test
  void regressionUnknownClientAndUnknownUserDoNotEscapeTheFailureHandler() throws Exception {
    mvc.perform(login(new MockHttpSession(), "missing-audit-client", "missing-audit-user", "bad"))
        .andExpect(status().isFound());
  }

  @Test
  void regressionLoginCannotOverrideTheValidatedSavedClient() throws Exception {
    var target = fixture(false);
    var supplied = fixture(false);
    var start =
        mvc.perform(authorize(target, new MockHttpSession(), "openid profile"))
            .andExpect(status().isFound())
            .andReturn();
    var session = (MockHttpSession) start.getRequest().getSession(false);
    assertNull(session.getAttribute("SPRING_SECURITY_SAVED_REQUEST"));
    mvc.perform(
            login(
                    session,
                    supplied.client().getClientId(),
                    target.user().getUsername(),
                    "wrong-password")
                .param("transaction_id", transactionId(start.getResponse().getRedirectedUrl())))
        .andExpect(status().isFound());
    int targetAttempts = auditedPasswordFailures(target.user().getUserId(), target.client().getClientId());
    int suppliedAttempts = auditedPasswordFailures(target.user().getUserId(), supplied.client().getClientId());
    assertEquals(
        1,
        targetAttempts,
        "Attempt must belong to the validated authorization target; target="
            + targetAttempts
            + ", supplied="
            + suppliedAttempts);
    assertEquals(
        0, suppliedAttempts, "Form client_id must not redirect account security accounting");
  }

  @Test
  void regressionMissingCodeIsInvalidRequestControl() throws Exception {
    var f = fixture(false);
    mvc.perform(codeRequest(f).param("redirect_uri", "https://client.test/cb"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @ParameterizedTest
  @ValueSource(strings = {" ", "\t"})
  void loginUsernameNormalizationPreservesAuditAttributionAndExistingLocks(String padding)
      throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    String page = beginLogin(f, session);
    String username = padding + f.user().getUsername() + padding;
    mvc.perform(
            login(session, f.client().getClientId(), username, "wrong-password")
                .param("transaction_id", transactionId(page)))
        .andExpect(status().isFound());
    var key = new UserAppKey(f.user().getUserId(), f.client().getApp().getId());
    assertEquals(1, auditedPasswordFailures(f.user().getUserId(), f.client().getClientId()));
    assertFalse(states.existsById(key), "Anonymous failures must not create account lock state");
    states.saveAndFlush(
        UserAppState.builder()
            .id(key)
            .lockPwdUntil(java.time.Instant.now().plusSeconds(300))
            .build());
    mvc.perform(
            login(session, f.client().getClientId(), username, "wrong-password")
                .param("transaction_id", transactionId(page)))
        .andExpect(status().isFound())
        .andExpect(
            header().string("Location", org.hamcrest.Matchers.containsString("&locked=pwd")));
    assertNull(session.getAttribute("SPRING_SECURITY_CONTEXT"));
  }

  @Test
  void regressionEmptyCodeIsEquivalentToOmittedCode() throws Exception {
    var f = fixture(false);
    mvc.perform(codeRequest(f).param("code", "").param("redirect_uri", "https://client.test/cb"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void regressionEmptyRedirectUriIsEquivalentToOmittedRedirectUri() throws Exception {
    var f = fixture(false);
    mvc.perform(codeRequest(f).param("code", f.code()).param("redirect_uri", ""))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void regressionEmptyRefreshTokenIsEquivalentToOmittedRefreshToken() throws Exception {
    var f = fixture(false);
    mvc.perform(form("/token", f).param("grant_type", "refresh_token").param("refresh_token", ""))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void regressionEmptyOptionalRefreshScopeIsEquivalentToOmittedScope() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    mvc.perform(
            form("/token", f)
                .param("grant_type", "refresh_token")
                .param("refresh_token", (String) issued.get("refresh_token"))
                .param("scope", ""))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.scope").value("openid profile email offline_access"));
  }

  @Test
  void regressionEmptyRevocationTokenIsAnUnknownTokenControl() throws Exception {
    var f = fixture(false);
    mvc.perform(form("/revoke", f).param("token", "")).andExpect(status().isOk());
  }

  @Test
  void regressionEmptyIntrospectionTokenIsInactiveControl() throws Exception {
    var f = fixture(true);
    mvc.perform(form("/introspect", f).param("token", ""))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));
  }

  @ParameterizedTest
  @ValueSource(strings = {"openid\tprofile", "openid\nprofile"})
  void regressionScopeUsesOnlyAsciiSpaceAsSeparator(String scope) throws Exception {
    var f = fixture(false);
    mvc.perform(authorize(f, authenticatedSession(f), scope))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=invalid_scope")));
  }

  @Test
  void regressionValidAsciiSpaceScopeControl() throws Exception {
    var f = fixture(false);
    mvc.perform(authorize(f, authenticatedSession(f), "openid profile"))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
  }

  private MockHttpServletRequestBuilder login(
      MockHttpSession session, String client, String username, String password) {
    return post("/auth-server/login")
        .contextPath("/auth-server")
        .servletPath("/login")
        .session(session)
        .with(csrf())
        .param("client_id", client)
        .param("username", username)
        .param("password", password);
  }

  private MockHttpSession authenticatedSession(Fixture f) throws Exception {
    var consent = new Consent();
    consent.setClient(f.client());
    consent.setUser(f.user());
    consent.setScopes("openid profile email offline_access");
    consents.save(consent);
    var session = new MockHttpSession();
    String page = beginLogin(f, session);
    String resumed =
        mvc.perform(loginFor(f, session, page))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    mvc.perform(get(java.net.URI.create(resumed)).contextPath("/auth-server").session(session))
        .andExpect(status().isFound());
    return session;
  }

  private MockHttpServletRequestBuilder authorize(
      Fixture f, MockHttpSession session, String scope) {
    return get("/auth-server/authorize")
        .contextPath("/auth-server")
        .session(session)
        .param("response_type", "code")
        .param("client_id", f.client().getClientId())
        .param("redirect_uri", "https://client.test/cb")
        .param("scope", scope)
        .param("state", "regression-review-state")
        .param("nonce", "regression-review-nonce")
        .param(
            "code_challenge",
            codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge())
        .param("code_challenge_method", "S256");
  }

  private MockHttpServletRequestBuilder form(String path, Fixture f) {
    var request = post("/auth-server" + path)
        .contextPath("/auth-server")
        .contentType("application/x-www-form-urlencoded")
        .param("client_id", f.client().getClientId());
    if (f.client().isConfidential())
      request.header("Authorization", clientAuthorization(f.client(), "client-secret"));
    return request;
  }

  private MockHttpServletRequestBuilder codeRequest(Fixture f) {
    return form("/token", f)
        .param("grant_type", "authorization_code")
        .param("code_verifier", f.verifier());
  }

  @Test
  void parallelInitialLoginsRemainBoundToTheirOwnApplications() throws Exception {
    var first = fixture(false);
    var second = fixture(false);
    var session = new MockHttpSession();
    String firstPage = beginLogin(first, session);
    String secondPage = beginLogin(second, session);
    assertNotEquals(transactionId(firstPage), transactionId(secondPage));
    mvc.perform(
            loginFor(first, session, firstPage)
                .param("client_id", second.client().getClientId())
                .with(
                    request -> {
                      request.setParameter("password", "incorrect");
                      return request;
                    }))
        .andExpect(status().isFound());
    mvc.perform(
            loginFor(first, session, secondPage)
                .param("client_id", first.client().getClientId())
                .with(
                    request -> {
                      request.setParameter("password", "incorrect");
                      return request;
                    }))
        .andExpect(status().isFound());
    assertEquals(
        1,
        auditedPasswordFailures(first.user().getUserId(), first.client().getClientId()));
    assertEquals(
        1,
        auditedPasswordFailures(first.user().getUserId(), second.client().getClientId()));
  }

  @Test
  void expiredOrDuplicateLoginTransactionsCannotAuthenticate() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    String page = beginLogin(f, session);
    var selected = new org.springframework.mock.web.MockHttpServletRequest();
    selected.setSession(session);
    selected.setParameter("transaction_id", transactionId(page));
    var flow = es.construk.authserver.web.PreAuthContext.get(selected);
    mvc.perform(loginFor(f, session, page).param("transaction_id", transactionId(page)))
        .andExpect(redirectedUrl("/auth-server/login.html?error=session"));
    org.springframework.test.util.ReflectionTestUtils.setField(
        flow, "expiresAt", java.time.Instant.now().minusSeconds(1));
    mvc.perform(loginFor(f, session, page))
        .andExpect(redirectedUrl("/auth-server/login.html?error=session"));
    assertNull(session.getAttribute("SPRING_SECURITY_CONTEXT"));
  }

  @Test
  void formClientAloneCannotStartLoginOrIncrementCounters() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    mvc.perform(
            login(session, f.client().getClientId(), f.user().getUsername(), "TestPassword123!"))
        .andExpect(redirectedUrl("/auth-server/login.html?error=session"));
    assertNull(session.getAttribute("SPRING_SECURITY_CONTEXT"));
    assertTrue(
        states
            .findById(new UserAppKey(f.user().getUserId(), f.client().getApp().getId()))
            .isEmpty());
  }

  @ParameterizedTest
  @ValueSource(strings = {"username", "password"})
  void ambiguousLoginCredentialsCannotAuthenticate(String field) throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    String page = beginLogin(f, session);
    mvc.perform(loginFor(f, session, page).param(field, "second-value"))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.endsWith("&error=session")));
    assertNull(session.getAttribute("SPRING_SECURITY_CONTEXT"));
  }

  @Test
  void concurrentContinuationRequestsIssueOnlyOneCode() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    String page = beginLogin(f, session);
    String resumed =
        mvc.perform(loginFor(f, session, page))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    mvc.perform(get(java.net.URI.create(resumed)).contextPath("/auth-server").session(session))
        .andExpect(status().isFound());
    String continuation =
        mvc.perform(
                post("/auth-server/consent/decide")
                    .contextPath("/auth-server")
                    .session(session)
                    .with(csrf())
                    .param("decision", "accept")
                    .param("transaction_id", transactionId(resumed)))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    var executor = java.util.concurrent.Executors.newFixedThreadPool(2);
    var ready = new java.util.concurrent.CountDownLatch(2);
    var go = new java.util.concurrent.CountDownLatch(1);
    try {
      java.util.concurrent.Callable<String> consume =
          () -> {
            ready.countDown();
            go.await();
            return mvc.perform(
                    get(java.net.URI.create(continuation))
                        .contextPath("/auth-server")
                        .session(session))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
          };
      var first = executor.submit(consume);
      var second = executor.submit(consume);
      assertTrue(ready.await(5, java.util.concurrent.TimeUnit.SECONDS));
      go.countDown();
      var locations =
          java.util.List.of(
              first.get(120, java.util.concurrent.TimeUnit.SECONDS),
              second.get(120, java.util.concurrent.TimeUnit.SECONDS));
      assertEquals(1, locations.stream().filter(location -> location.contains("?code=")).count());
      assertEquals(
          1,
          locations.stream()
              .filter(location -> location.contains("error=invalid_request"))
              .count());
    } finally {
      go.countDown();
      executor.shutdownNow();
    }
  }

  @Test
  void aClientDeletedDuringLoginEndsTheFlowWithoutAnUnhandledException() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    String page = beginLogin(f, session);
    adminApps.deleteClient(f.client().getClientId());
    mvc.perform(loginFor(f, session, page))
        .andExpect(redirectedUrl("/auth-server/login.html?error=session"));
    assertNull(session.getAttribute("SPRING_SECURITY_CONTEXT"));
  }
}
