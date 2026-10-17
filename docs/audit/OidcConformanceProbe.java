package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.util.TokenDigests;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Targeted interoperability probes for the audit of 2026-10-07.
 * Assertions express the desired protocol behavior, so known gaps FAIL.
 * This is intentionally outside src/test and is not part of the normal green suite.
 * Reuses only disposable H2 fixtures and the mocked mail sender of SecurityFlowTest.
 */
class OidcConformanceProbe extends SecurityFlowTest {
  private static final String SCOPES = "openid profile email offline_access";

  private MockHttpSession loggedSession(Fixture f) throws Exception {
    Consent consent = new Consent();
    consent.setClient(f.client());
    consent.setUser(f.user());
    consent.setScopes(SCOPES);
    consents.save(consent);
    var session = new MockHttpSession();
    mvc.perform(post("/auth-server/login").contextPath("/auth-server")
            .session(session).with(csrf()).param("username", f.user().getUsername())
            .param("password", "TestPassword123!"))
        .andExpect(status().isFound());
    return session;
  }

  private MockHttpServletRequestBuilder authorize(
      MockHttpServletRequestBuilder request, Fixture f, MockHttpSession session) {
    return request.contextPath("/auth-server").session(session)
        .param("response_type", "code").param("client_id", f.client().getClientId())
        .param("redirect_uri", "https://client.test/cb").param("scope", SCOPES)
        .param("state", "audit-state").param("nonce", "audit-nonce")
        .param("code_challenge", codes.findById(TokenDigests.digest(f.code()))
            .orElseThrow().getCodeChallenge())
        .param("code_challenge_method", "S256");
  }

  @Test
  void oidcAuthorizationAcceptsPost() throws Exception {
    var f = fixture(false);
    mvc.perform(authorize(post("/auth-server/authorize"), f, loggedSession(f)).with(csrf()))
        .andExpect(status().isFound());
  }

  @Test
  void oidcUserInfoAcceptsPost() throws Exception {
    var f = fixture(false);
    String access = (String) exchange(f).get("access_token");
    mvc.perform(post("/auth-server/userinfo").contextPath("/auth-server")
            .header("Authorization", "Bearer " + access))
        .andExpect(status().isOk()).andExpect(jsonPath("$.sub").value(f.user().getUserId()));
  }

  @Test
  void oidcPromptLoginRequestsReauthentication() throws Exception {
    var f = fixture(false);
    var response = mvc.perform(authorize(get("/auth-server/authorize"), f, loggedSession(f))
            .param("prompt", "login"))
        .andExpect(status().isFound()).andReturn().getResponse();
    assertTrue(response.getRedirectedUrl().contains("/login.html"),
        "prompt=login should initiate fresh authentication, not return invalid_request");
  }

  @Test
  void oidcMaxAgeZeroRequestsReauthentication() throws Exception {
    var f = fixture(false);
    var response = mvc.perform(authorize(get("/auth-server/authorize"), f, loggedSession(f))
            .param("max_age", "0"))
        .andExpect(status().isFound()).andReturn().getResponse();
    assertTrue(response.getRedirectedUrl().contains("/login.html"),
        "max_age=0 should initiate fresh authentication, not immediately issue a code");
  }

  @Test
  void oidcMaxAgeReturnsAuthenticationTime() throws Exception {
    var f = fixture(false);
    String location = mvc.perform(authorize(get("/auth-server/authorize"), f, loggedSession(f))
            .param("max_age", "3600"))
        .andExpect(status().isFound()).andReturn().getResponse().getRedirectedUrl();
    String rawCode = null;
    for (String parameter : URI.create(location).getRawQuery().split("&")) {
      if (parameter.startsWith("code="))
        rawCode = URLDecoder.decode(parameter.substring(5), StandardCharsets.UTF_8);
    }
    assertNotNull(rawCode, "An authenticated session with consent should return a code");
    var issued = tokenService.exchangeCodeForTokens(null, rawCode, "https://client.test/cb",
        f.client().getClientId(), null, f.verifier());
    assertNotNull(SignedJWT.parse((String) issued.get("id_token")).getJWTClaimsSet()
        .getClaim("auth_time"), "max_age requires auth_time in the returned ID token");
  }

  @Test
  void oidcRefreshReportsEffectiveScope() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String body = mvc.perform(post("/auth-server/token").contextPath("/auth-server")
            .contentType("application/x-www-form-urlencoded").param("grant_type", "refresh_token")
            .param("client_id", f.client().getClientId())
            .param("refresh_token", (String) issued.get("refresh_token")).param("scope", "openid"))
        .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
    String access = JsonPath.read(body, "$.access_token");
    String effectiveScope = tokenIntrospection.introspect(access, "access_token").scope();
    Map<String, Object> payload = JsonPath.parse(body).read("$");
    assertTrue("openid".equals(effectiveScope) || effectiveScope.equals(payload.get("scope")),
        "A scope different from the request must be accurately reported in the token response");
  }

  @Test
  void oidcRefreshRejectsUnknownScope() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    mvc.perform(post("/auth-server/token").contextPath("/auth-server")
            .contentType("application/x-www-form-urlencoded").param("grant_type", "refresh_token")
            .param("client_id", f.client().getClientId())
            .param("refresh_token", (String) issued.get("refresh_token"))
            .param("scope", "openid ungranted-scope"))
        .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_scope"));
  }

  @Test
  void oidcLogoutAcceptsHintWithoutMandatoryRedirectOrClientId() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    String idToken = (String) exchange(f).get("id_token");
    mvc.perform(get("/auth-server/logout").contextPath("/auth-server").session(session)
            .param("id_token_hint", idToken))
        .andExpect(status().isOk()); // A confirmation page is allowed; no redirect was requested.
  }

  @Test
  void oidcDiscoveryDisablesUnsupportedRequestUri() throws Exception {
    mvc.perform(get("/auth-server/.well-known/openid-configuration").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.request_uri_parameter_supported").value(false));
  }

  @Test
  void oidcRequestUriFailsExplicitly() throws Exception {
    var f = fixture(false);
    String location = mvc.perform(authorize(get("/auth-server/authorize"), f, loggedSession(f))
            .param("request_uri", "https://client.test/signed-request.jwt"))
        .andExpect(status().isFound()).andReturn().getResponse().getRedirectedUrl();
    assertTrue(location.contains("error=request_uri_not_supported"),
        "An unsupported request_uri must not silently issue a code from the outer parameters");
  }

  @Test
  void oidcRequestObjectFailsExplicitly() throws Exception {
    var f = fixture(false);
    String location = mvc.perform(authorize(get("/auth-server/authorize"), f, loggedSession(f))
            .param("request", "unsupported.jwt.object"))
        .andExpect(status().isFound()).andReturn().getResponse().getRedirectedUrl();
    assertTrue(location.contains("error=request_not_supported"),
        "An unsupported request object must produce request_not_supported");
  }

  @Test
  void oidcMalformedTokenRequestReturnsOAuthJsonError() throws Exception {
    var f = fixture(false);
    mvc.perform(post("/auth-server/token").contextPath("/auth-server")
            .contentType("application/x-www-form-urlencoded")
            .param("grant_type", "authorization_code").param("client_id", f.client().getClientId())
            .param("redirect_uri", "https://client.test/cb")) // Missing required code.
        .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_request"));
  }
}
