package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.util.TokenDigests;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Independent diagnostic assertions. Kept outside src/test because failures are audit findings. */
class OidcSecondReviewProbe extends SecurityFlowTest {
  private static final String SCOPES = "openid profile email offline_access";

  @Test
  void reviewMissingGrantTypeIsInvalidRequest() throws Exception {
    var f = fixture(false);
    mvc.perform(post("/auth-server/token").contextPath("/auth-server")
            .contentType("application/x-www-form-urlencoded")
            .param("client_id", f.client().getClientId()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void reviewMissingResponseTypeUsesTrustedErrorRedirect() throws Exception {
    var f = fixture(false);
    mvc.perform(baseAuthorize(f, loggedSession(f)))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=invalid_request")))
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("state=review-state")));
  }

  @Test
  void reviewUnsupportedResponseModeDoesNotIssueCode() throws Exception {
    var f = fixture(false);
    mvc.perform(baseAuthorize(f, loggedSession(f)).param("response_type", "code")
            .param("response_mode", "unsupported-mode"))
        .andExpect(status().isBadRequest())
        .andExpect(header().doesNotExist("Location"));
  }

  @Test
  void reviewIdTokenHintForOtherSubjectCannotSilentlyAuthorizeCurrentUser() throws Exception {
    var f = fixture(false);
    var other = fixture(false);
    var code = codes.findById(TokenDigests.digest(f.code())).orElseThrow();
    code.setUser(other.user());
    codes.save(code);
    String hint = (String) exchange(f).get("id_token");
    mvc.perform(baseAuthorize(f, loggedSession(f)).param("response_type", "code")
            .param("prompt", "none").param("id_token_hint", hint))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
  }

  @Test
  void reviewLocalesDisplayAndAcrMeetMinimumTolerance() throws Exception {
    var f = fixture(false);
    mvc.perform(baseAuthorize(f, loggedSession(f)).param("response_type", "code")
            .param("display", "popup").param("ui_locales", "es en")
            .param("claims_locales", "es").param("acr_values", "urn:example:level2"))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
  }

  @Test
  void reviewUserInfoRejectsInvalidBearerWithStandardChallenge() throws Exception {
    mvc.perform(get("/auth-server/userinfo").contextPath("/auth-server")
            .header("Authorization", "Bearer invalid-token"))
        .andExpect(status().isUnauthorized())
        .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.containsString("invalid_token")));
  }

  private MockHttpSession loggedSession(Fixture f) throws Exception {
    var consent = new Consent();
    consent.setClient(f.client());
    consent.setUser(f.user());
    consent.setScopes(SCOPES);
    consents.save(consent);
    var session = new MockHttpSession();
    mvc.perform(post("/auth-server/login").contextPath("/auth-server").session(session)
            .with(csrf()).param("username", f.user().getUsername()).param("password", "TestPassword123!"))
        .andExpect(status().isFound());
    return session;
  }

  private MockHttpServletRequestBuilder baseAuthorize(Fixture f, MockHttpSession session) {
    return get("/auth-server/authorize").contextPath("/auth-server").session(session)
        .param("client_id", f.client().getClientId()).param("redirect_uri", "https://client.test/cb")
        .param("scope", SCOPES).param("state", "review-state").param("nonce", "review-nonce")
        .param("code_challenge", codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge())
        .param("code_challenge_method", "S256");
  }
}
