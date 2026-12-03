package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;

/**
 * Gestión AS-G1: the hosted login and the password-recovery request keep their own limits when no
 * edge protection (Cloudflare Access, WAF rules) sits in front. Runs through the whole application
 * filter chain, not the filter alone. Limits are documented in docs/LIMITES_POR_AMBITO.md.
 */
class LoginWithoutEdgeProtectionTest extends SecurityFlowTestSupport {

  private MockHttpServletResponse attempt(String path, String address, String username)
      throws Exception {
    return mvc.perform(
            post(path)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .with(csrf())
                .with(
                    request -> {
                      request.setRemoteAddr(address);
                      return request;
                    })
                .param("username", username)
                .param("password", "not-the-password-1A!"))
        .andReturn()
        .getResponse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/login", "/password/recovery/request"})
  void oneSourceGetsTwentyAttemptsAMinuteAcrossAccounts(String path) throws Exception {
    String address = path.equals("/login") ? "198.51.100.71" : "198.51.100.72";
    for (int i = 0; i < 20; i++)
      assertNotEquals(429, attempt(path, address, "as-g1-spray-" + i).getStatus(), "intento " + i);

    var refused = attempt(path, address, "as-g1-spray-next");
    assertEquals(429, refused.getStatus());
    assertNotNull(refused.getHeader("Retry-After"));
    assertTrue(Long.parseLong(refused.getHeader("Retry-After")) > 0);
  }

  @Test
  void oneAccountFromOneSourceGetsTenAttemptsAMinute() throws Exception {
    for (int i = 0; i < 10; i++)
      assertNotEquals(429, attempt("/login", "198.51.100.73", "as-g1-target").getStatus());

    assertEquals(429, attempt("/login", "198.51.100.73", "as-g1-target").getStatus());
    // Another source keeps its own budget for that account (the account-wide cap is separate).
    assertNotEquals(429, attempt("/login", "198.51.100.74", "as-g1-target").getStatus());
  }

  @Test
  void forwardedHeadersFromAnUntrustedPeerDoNotResetTheBudget() throws Exception {
    for (int i = 0; i < 20; i++) attempt("/login", "198.51.100.75", "as-g1-forged-" + i);

    var forged =
        mvc.perform(
                post("/login")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .with(csrf())
                    .with(
                        request -> {
                          request.setRemoteAddr("198.51.100.75");
                          return request;
                        })
                    .header("X-Forwarded-For", "203.0.113.9")
                    .header("CF-Connecting-IP", "203.0.113.9")
                    .param("username", "as-g1-forged-next")
                    .param("password", "not-the-password-1A!"))
            .andReturn()
            .getResponse();
    assertEquals(429, forged.getStatus());
  }
}
