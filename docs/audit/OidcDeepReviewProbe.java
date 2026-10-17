package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.jpa.entity.UserAppKey;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.util.TokenDigests;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Audit assertions, outside the regular suite because failures identify unresolved findings. */
class OidcDeepReviewProbe extends SecurityFlowTest {
  @Autowired UserAppStateRepository states;

  @Test
  void deepValidLoginWithRealServletPathIsControlled() throws Exception {
    var f = fixture(false);
    mvc.perform(
            login(
                new MockHttpSession(),
                f.client().getClientId(),
                f.user().getUsername(),
                "TestPassword123!"))
        .andExpect(status().isFound());
  }

  @Test
  void deepUnknownClientAndExistingUserDoNotEscapeTheLoginFilter() throws Exception {
    var f = fixture(false);
    mvc.perform(login(new MockHttpSession(), "missing-audit-client", f.user().getUsername(), "bad"))
        .andExpect(status().isFound());
  }

  @Test
  void deepUnknownClientAndUnknownUserDoNotEscapeTheFailureHandler() throws Exception {
    mvc.perform(login(new MockHttpSession(), "missing-audit-client", "missing-audit-user", "bad"))
        .andExpect(status().isFound());
  }

  @Test
  void deepLoginCannotOverrideTheValidatedSavedClient() throws Exception {
    var target = fixture(false);
    var supplied = fixture(false);
    var start =
        mvc.perform(authorize(target, new MockHttpSession(), "openid profile"))
            .andExpect(status().isFound())
            .andReturn();
    var session = (MockHttpSession) start.getRequest().getSession(false);
    assertNotNull(session.getAttribute("SPRING_SECURITY_SAVED_REQUEST"));
    mvc.perform(
            login(
                session,
                supplied.client().getClientId(),
                target.user().getUsername(),
                "wrong-password"))
        .andExpect(status().isFound());
    int targetAttempts =
        states
            .findById(new UserAppKey(target.user().getUserId(), target.client().getApp().getId()))
            .map(s -> s.getPwdAttempts())
            .orElse(0);
    int suppliedAttempts =
        states
            .findById(new UserAppKey(target.user().getUserId(), supplied.client().getApp().getId()))
            .map(s -> s.getPwdAttempts())
            .orElse(0);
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
  void deepMissingCodeIsInvalidRequestControl() throws Exception {
    var f = fixture(false);
    mvc.perform(codeRequest(f).param("redirect_uri", "https://client.test/cb"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void deepEmptyCodeIsEquivalentToOmittedCode() throws Exception {
    var f = fixture(false);
    mvc.perform(codeRequest(f).param("code", "").param("redirect_uri", "https://client.test/cb"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void deepEmptyRedirectUriIsEquivalentToOmittedRedirectUri() throws Exception {
    var f = fixture(false);
    mvc.perform(codeRequest(f).param("code", f.code()).param("redirect_uri", ""))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void deepEmptyRefreshTokenIsEquivalentToOmittedRefreshToken() throws Exception {
    var f = fixture(false);
    mvc.perform(form("/token", f).param("grant_type", "refresh_token").param("refresh_token", ""))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void deepEmptyOptionalRefreshScopeIsEquivalentToOmittedScope() throws Exception {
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
  void deepEmptyRevocationTokenIsAnUnknownTokenControl() throws Exception {
    var f = fixture(false);
    mvc.perform(form("/revoke", f).param("token", "")).andExpect(status().isOk());
  }

  @Test
  void deepEmptyIntrospectionTokenIsInactiveControl() throws Exception {
    var f = fixture(true);
    mvc.perform(form("/introspect", f).param("client_secret", "client-secret").param("token", ""))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));
  }

  @ParameterizedTest
  @ValueSource(strings = {"openid\tprofile", "openid\nprofile"})
  void deepScopeUsesOnlyAsciiSpaceAsSeparator(String scope) throws Exception {
    var f = fixture(false);
    mvc.perform(authorize(f, authenticatedSession(f), scope))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=invalid_scope")));
  }

  @Test
  void deepValidAsciiSpaceScopeControl() throws Exception {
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
    mvc.perform(
            login(session, f.client().getClientId(), f.user().getUsername(), "TestPassword123!"))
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
        .param("state", "deep-review-state")
        .param("nonce", "deep-review-nonce")
        .param(
            "code_challenge",
            codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge())
        .param("code_challenge_method", "S256");
  }

  private MockHttpServletRequestBuilder form(String path, Fixture f) {
    return post("/auth-server" + path)
        .contextPath("/auth-server")
        .contentType("application/x-www-form-urlencoded")
        .param("client_id", f.client().getClientId());
  }

  private MockHttpServletRequestBuilder codeRequest(Fixture f) {
    return form("/token", f)
        .param("grant_type", "authorization_code")
        .param("code_verifier", f.verifier());
  }
}
