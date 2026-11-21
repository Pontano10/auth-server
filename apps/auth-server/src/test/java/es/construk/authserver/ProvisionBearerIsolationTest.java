package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;

/**
 * /provision accepts Bearer only for machine tokens (P2.15). A person's token, even the portal token
 * of a superadministrator, must not create or read people in any app: it carries neither the
 * machine audience nor the step-up of the admin API.
 */
class ProvisionBearerIsolationTest extends BrowserSessionTestSupport {

  @Test
  void aSuperadminsPersonalTokenIsRejectedOnProvision() throws Exception {
    var f = fixture(false);
    adminAudience(f);
    var issued = redeem(f, webCode(f, new MockHttpSession(), false));
    String token = (String) issued.get("access_token");
    assertNotNull(token);
    String app = f.client().getApp().getCode();
    long before = users.count();

    mvc.perform(
            post("/auth-server/provision/apps/" + app + "/users")
                .contextPath("/auth-server")
                .contentType(MediaType.APPLICATION_JSON)
                .header("Authorization", "Bearer " + token)
                .content("{\"username\":\"intruder-made\",\"email\":\"intruder@example.test\"}"))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            get("/auth-server/provision/apps/" + app + "/users")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + token))
        .andExpect(status().isUnauthorized());
    assertEquals(before, users.count(), "nothing was created");
  }
}
