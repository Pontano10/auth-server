package es.construk.authserver;

import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

@TestPropertySource(properties = "auth.par.require-pushed-authorization-requests=true")
class ParRequiredAuthorizationRedirectTest extends SecurityFlowTestSupport {
  @Test
  void unsupportedModeNeverRedirectsAndRegisteredCallbackStillReceivesApplicableErrors()
      throws Exception {
    var fixture = fixture(false);
    String clientId = fixture.client().getClientId();

    for (boolean formPost : new boolean[] {false, true}) {
      for (String redirect :
          List.of(
              "https://unregistered.test/cb", "javascript:alert(1)", "https://client.test/cb")) {
        mvc.perform(authorize(formPost, clientId, redirect, "fragment"))
            .andExpect(status().isBadRequest())
            .andExpect(header().doesNotExist("Location"));
      }
      mvc.perform(authorize(formPost, "unknown-client", "https://unregistered.test/cb", "fragment"))
          .andExpect(status().isBadRequest())
          .andExpect(header().doesNotExist("Location"));
      mvc.perform(authorize(formPost, clientId, "https://unregistered.test/cb", "query"))
          .andExpect(status().isBadRequest())
          .andExpect(header().doesNotExist("Location"));
      mvc.perform(authorize(formPost, clientId, "https://client.test/cb", "query"))
          .andExpect(status().isFound())
          .andExpect(
              header()
                  .string(
                      "Location", startsWith("https://client.test/cb?error=invalid_request")));
    }
  }

  private static MockHttpServletRequestBuilder authorize(
      boolean formPost, String clientId, String redirect, String responseMode) {
    MockHttpServletRequestBuilder request =
        formPost
            ? post("/auth-server/authorize").contentType(MediaType.APPLICATION_FORM_URLENCODED)
            : get("/auth-server/authorize");
    return request
        .contextPath("/auth-server")
        .param("client_id", clientId)
        .param("redirect_uri", redirect)
        .param("response_type", "code")
        .param("scope", "openid")
        .param("code_challenge", "a".repeat(43))
        .param("code_challenge_method", "S256")
        .param("response_mode", responseMode);
  }
}
