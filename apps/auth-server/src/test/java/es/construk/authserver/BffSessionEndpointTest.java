package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.bff.*;
import jakarta.servlet.http.Cookie;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;

/** BFF-02 step 2: `/session` reports the RP session and never exposes tokens. */
@TestPropertySource(
    properties = {
      "bff.portal-admin.issuer=https://auth.test/auth-server",
      "bff.portal-admin.client-secret=bff-test-only-secret-with-32-characters",
      "bff.portal-admin.origin=https://auth.test"
    })
class BffSessionEndpointTest extends SecurityFlowTestSupport {
  @Autowired BffSessionStore store;

  @Test
  void withoutASessionTheAnswerIsAnonymous() throws Exception {
    mvc.perform(get("/bff/portal-admin/session"))
        .andExpect(status().isOk())
        .andExpect(header().string("Cache-Control", "no-store"))
        .andExpect(jsonPath("$.authenticated").value(false))
        .andExpect(header().doesNotExist("Set-Cookie"));
    mvc.perform(
            get("/bff/portal-admin/session")
                .cookie(new Cookie(BffCookies.SESSION, InMemoryBffSessionStore_newId())))
        .andExpect(jsonPath("$.authenticated").value(false))
        .andExpect(
            header()
                .string(
                    "Set-Cookie",
                    org.hamcrest.Matchers.allOf(
                        org.hamcrest.Matchers.startsWith(BffCookies.SESSION + "=;"),
                        org.hamcrest.Matchers.containsString("Max-Age=0"))));
  }

  @Test
  void aLiveSessionShowsTheUserButNoTokens() throws Exception {
    Instant now = Instant.now();
    String id =
        store.create(
            new BffSession(
                "user-1", "sid-1", "alice", "Alice", List.of("pwd", "otp"), now,
                new BffSession.Tokens("secret-access", now.plusSeconds(60), "secret-refresh",
                    "secret-id"),
                "csrf-1", now, now, now.plusSeconds(3600)));
    var body =
        mvc.perform(get("/bff/portal-admin/session").cookie(new Cookie(BffCookies.SESSION, id)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.authenticated").value(true))
            .andExpect(jsonPath("$.sub").value("user-1"))
            .andExpect(jsonPath("$.preferred_username").value("alice"))
            .andExpect(jsonPath("$.amr[1]").value("otp"))
            .andExpect(jsonPath("$.csrfToken").value("csrf-1"))
            // A session without its own times runs under the environment's.
            .andExpect(jsonPath("$.limits.idleSeconds").value(1800))
            .andExpect(jsonPath("$.limits.idleSource").value("environment"))
            .andExpect(jsonPath("$.limits.absoluteSeconds").value(3600))
            .andExpect(jsonPath("$.limits.absoluteSource").value("client_profile"))
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertFalse(body.contains("secret-"), body);
    Cookie duplicate = new Cookie(BffCookies.SESSION, id);
    mvc.perform(
            get("/bff/portal-admin/session")
                .cookie(new Cookie(BffCookies.SESSION, id), duplicate))
        .andExpect(jsonPath("$.authenticated").value(false));
  }

  @Test
  void cookiesCarryTheHostPrefixAttributes() {
    var response = new org.springframework.mock.web.MockHttpServletResponse();
    BffCookies.writeSession(response, "abc");
    BffCookies.writeTransaction(response, "tx");
    List<String> cookies = response.getHeaders("Set-Cookie");
    assertEquals(
        List.of(
            "__Host-portal-admin-session=abc; Path=/; Secure; HttpOnly; SameSite=Strict",
            "__Host-portal-admin-tx=tx; Path=/; Max-Age=600; Expires="
                + cookies.get(1).replaceAll(".*Expires=([^;]+);.*", "$1")
                + "; Secure; HttpOnly; SameSite=Lax"),
        cookies);
  }

  private static String InMemoryBffSessionStore_newId() {
    return "A".repeat(43);
  }
}
