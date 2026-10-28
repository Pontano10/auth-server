package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.repository.UserTotpRepository;
import es.construk.authserver.security.Totp;
import java.net.URI;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.ObjectMapper;

class TotpFlowTest extends BrowserSessionTestSupport {
  @Autowired ObjectMapper json;
  @Autowired UserTotpRepository totps;

  record Session(Fixture f, Map<String, Object> issued) {
    String id() {
      return f.user().getUserId();
    }

    MockHttpServletRequestBuilder auth(MockHttpServletRequestBuilder r) {
      return r.header("Authorization", "Bearer " + issued.get("access_token"));
    }
  }

  Session passwordLogin() throws Exception {
    var f = fixture(false);
    adminAudience(f);
    return new Session(f, redeem(f, webCode(f, new MockHttpSession(), false)));
  }

  String enroll(Session s) throws Exception {
    String body =
        mvc.perform(s.auth(post("/admin/user/" + s.id() + "/totp/enroll")).contentType("application/json").content("{}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("uri").value(org.hamcrest.Matchers.startsWith("otpauth://totp/")))
            .andReturn()
            .getResponse()
            .getContentAsString();
    return json.readTree(body).path("secret").asString();
  }

  /** Runs the browser login and answers the second factor with {@code code} when asked. */
  String loginWith(Fixture f, MockHttpSession browser, String code, boolean expectError)
      throws Exception {
    String location =
        mvc.perform(authorize(f, browser, "login")).andReturn().getResponse().getRedirectedUrl();
    location =
        mvc.perform(loginFor(f, browser, location)).andReturn().getResponse().getRedirectedUrl();
    for (int i = 0; i < 8; i++) {
      if (location.startsWith("https://client.test/cb"))
        return org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("code");
      if (location.contains("/consent"))
        location =
            mvc.perform(
                    post("/auth-server/consent/decide")
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .param("transaction_id", transactionId(location))
                        .param("decision", "accept"))
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      else if (location.contains("/mfa")) {
        if (location.contains("error=")) {
          assertTrue(expectError, location);
          return location;
        }
        String flow = transactionId(location);
        mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
            .andExpect(status().isOk());
        mvc.perform(get("/auth-server/mfa/status").contextPath("/auth-server").session(browser).param("transaction_id", flow))
            .andExpect(jsonPath("method").value("TOTP"));
        location =
            mvc.perform(
                    post("/auth-server/mfa/verify")
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .contentType("application/x-www-form-urlencoded")
                        .param("transaction_id", flow)
                        .param("code", code))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      } else
        location =
            mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
    }
    throw new AssertionError(location);
  }

  @Test
  void enrolmentLoginReplayAndRemoval() throws Exception {
    var s = passwordLogin();
    String secret = enroll(s);
    String stored = totps.findById(s.id()).orElseThrow().getSecret();
    assertFalse(stored.contains(secret), "the secret is sealed at rest");

    mvc.perform(s.auth(post("/admin/user/" + s.id() + "/totp/confirm")).contentType("application/json").content("{\"code\":\"000000\"}"))
        .andExpect(status().isBadRequest());
    long now = Instant.now().getEpochSecond();
    String confirmation = Totp.codeAt(secret, now);
    mvc.perform(s.auth(post("/admin/user/" + s.id() + "/totp/confirm")).contentType("application/json").content("{\"code\":\"" + confirmation + "\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("enabled").value(true));
    var user = users.findById(s.id()).orElseThrow();
    assertTrue(user.isRequireMfa());
    assertEquals("TOTP", user.getMfaMethod());
    mvc.perform(s.auth(get("/admin/user/" + s.id() + "/totp")))
        .andExpect(jsonPath("enabled").value(true));
    mvc.perform(s.auth(post("/admin/user/" + s.id() + "/totp/enroll")).contentType("application/json").content("{}"))
        .andExpect(status().isConflict());

    // The code used to confirm cannot be replayed; the next step is inside the drift window.
    var wrong = new MockHttpSession();
    assertTrue(loginWith(s.f(), wrong, confirmation, true).contains("error=invalid_code"));
    var good = new MockHttpSession();
    String next = Totp.codeAt(secret, now + Totp.STEP_SECONDS);
    String code = loginWith(s.f(), good, next, false);
    var again = new MockHttpSession();
    assertTrue(loginWith(s.f(), again, next, true).contains("error=invalid_code"));

    var mfa = new Session(s.f(), redeem(s.f(), code));
    mvc.perform(mfa.auth(delete("/admin/user/" + s.id() + "/totp")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("enabled").value(false));
    assertTrue(totps.findById(s.id()).isEmpty());
    assertNotEquals("TOTP", users.findById(s.id()).orElseThrow().getMfaMethod());
  }

  @Test
  void pendingEnrolmentIsCancelledAfterFiveWrongCodes() throws Exception {
    var s = passwordLogin();
    enroll(s);
    for (int i = 0; i < 5; i++)
      mvc.perform(s.auth(post("/admin/user/" + s.id() + "/totp/confirm")).contentType("application/json").content("{\"code\":\"123456\"}"))
          .andExpect(status().isBadRequest());
    assertTrue(totps.findById(s.id()).isEmpty());
    mvc.perform(s.auth(post("/admin/user/" + s.id() + "/totp/confirm")).contentType("application/json").content("{\"code\":\"123456\"}"))
        .andExpect(status().isConflict());
  }

  @Test
  void removalNeedsMfaAndAnotherUserCannotEnrol() throws Exception {
    var s = passwordLogin();
    var other = passwordLogin();
    mvc.perform(other.auth(post("/admin/user/" + s.id() + "/totp/enroll")).contentType("application/json").content("{}"))
        .andExpect(status().isForbidden());
    String secret = enroll(s);
    String code = Totp.codeAt(secret, Instant.now().getEpochSecond());
    mvc.perform(s.auth(post("/admin/user/" + s.id() + "/totp/confirm")).contentType("application/json").content("{\"code\":\"" + code + "\"}"))
        .andExpect(status().isOk());
    mvc.perform(s.auth(delete("/admin/user/" + s.id() + "/totp")))
        .andExpect(status().is4xxClientError());
    assertTrue(totps.findById(s.id()).isPresent());
  }
}
