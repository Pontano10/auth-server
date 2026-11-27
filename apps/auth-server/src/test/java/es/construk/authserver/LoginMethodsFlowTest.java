package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.repository.LoginMethodPolicyRepository;
import es.construk.authserver.service.LoginMethodPolicyService;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;

/** The sign-in methods view decides what a login page offers and what it accepts. */
class LoginMethodsFlowTest extends BrowserSessionTestSupport {
  @Autowired LoginMethodPolicyService loginMethods;
  @Autowired LoginMethodPolicyRepository rows;
  @Autowired es.construk.authserver.jpa.repository.EmailLoginOverrideRepository scopes;

  @AfterEach
  void clean() {
    rows.deleteAll();
    scopes.deleteAll();
  }

  String loginPage(Fixture f, MockHttpSession browser) throws Exception {
    return mvc.perform(authorize(f, browser, "login"))
        .andExpect(status().isFound())
        .andReturn()
        .getResponse()
        .getRedirectedUrl();
  }

  @Test
  void withoutATransactionNothingIsRevealed() throws Exception {
    mvc.perform(get("/auth-server/login/methods").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
        .andExpect(jsonPath("$.methods").isEmpty());
  }

  @Test
  void aClientWithoutThePasswordRefusesTheFormAndAnOldSession() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    // A first sign-in with the password while the client still accepts it.
    webCode(f, browser, true);

    loginMethods.update(
        "client",
        f.client().getClientId(),
        new LoginMethodPolicyService.Setting(Map.of("PASSWORD", false, "EMAIL_CODE", true), "EMAIL_CODE"));

    // Single sign-on with the password session is no longer reused: the login page comes back.
    String page =
        mvc.perform(authorize(f, browser, null))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(page.contains("login.html"), page);
    String tx = transactionId(page);
    mvc.perform(
            get("/auth-server/login/methods")
                .contextPath("/auth-server")
                .session(browser)
                .param("transaction_id", tx))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.defaultMethod").value("EMAIL_CODE"))
        .andExpect(jsonPath("$.methods[0]").value("EMAIL_CODE"))
        .andExpect(jsonPath("$.methods[?(@ == 'PASSWORD')]").isEmpty());

    // The password form is refused on the server, not only hidden.
    String refused =
        mvc.perform(loginFor(f, browser, page))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(refused.contains("error=method"), refused);
  }

  @Test
  void anotherClientOfTheSameUserIsNotAffected() throws Exception {
    var f = fixture(false);
    var g = fixture(false);
    loginMethods.update(
        "client",
        g.client().getClientId(),
        new LoginMethodPolicyService.Setting(Map.of("EMAIL_CODE", true), null));
    var browser = new MockHttpSession();
    assertNotNull(webCode(f, browser, true));
    String page = loginPage(f, new MockHttpSession());
    assertTrue(page.contains("login.html"));
    assertFalse(loginMethods.allowed(f.client().getClientId(), "EMAIL_CODE"));
    assertTrue(loginMethods.allowed(g.client().getClientId(), "EMAIL_CODE"));
  }
}
