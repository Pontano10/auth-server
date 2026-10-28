package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.jpa.repository.AuditLogRepository;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.sendmail.EmailClient;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest(
    properties = {
      "spring.datasource.url=${audit.jdbc.url:jdbc:h2:mem:auth-audit;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE;LOCK_TIMEOUT=10000}",
      "spring.datasource.driver-class-name=${audit.jdbc.driver:org.h2.Driver}",
      "spring.datasource.username=${audit.jdbc.username:sa}",
      "spring.datasource.password=${audit.jdbc.password:}",
      "spring.jpa.hibernate.ddl-auto=${audit.jdbc.ddl:create-drop}",
      "app.pepper=test-only-audit-pepper-with-32-characters",
      "app.key-encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "oidc.issuer=https://auth.test/auth-server",
      "oidc.allowed-origins=https://client.test",
      "sendmail.smtp.host=127.0.0.1",
      "sendmail.smtp.username=test",
      "sendmail.smtp.password=test",
      "logging.level.root=WARN"
    })
@AutoConfigureMockMvc
class LoginHistoryApiTest {
  @MockitoBean EmailClient mail;
  @Autowired MockMvc mvc;
  @Autowired ObjectMapper json;
  @Autowired AuthLoginEventService events;
  @Autowired AuditLogRepository audit;

  RequestPostProcessor as(String role) {
    return opaqueToken()
        .attributes(
            a -> {
              a.put("sub", "bootstrap");
              a.put("aud", "GLOBAL_ADMIN");
              a.put("client_id", "history-test");
            })
        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_" + role));
  }

  @Test
  void aSuperadminSeesTheIpAndBrowserOfEachAttemptAndTheReadIsAudited() throws Exception {
    String user = "hist-" + UUID.randomUUID();
    events.logEvent(
        user, "web", "PASSWORD", false, "BAD_PASSWORD", "203.0.113.7",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/129.0 Safari/537.36");
    events.logEvent(
        user, "web", "PASSWORD", true, null, "203.0.113.8",
        "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0");

    var body =
        json.readTree(
            mvc.perform(
                    get("/admin/superadmin/insights/users/" + user + "/logins")
                        .with(as("superadmin")))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString());

    assertEquals(2, body.size());
    assertEquals("203.0.113.8", body.get(0).get("ipAddress").asText());
    assertEquals("Firefox en Linux", body.get(0).get("browser").asText());
    assertTrue(body.get(0).get("success").asBoolean());
    assertEquals("Chrome en Windows", body.get(1).get("browser").asText());
    assertEquals("BAD_PASSWORD", body.get(1).get("reason").asText());
    assertTrue(
        audit.findAll().stream()
            .anyMatch(a -> "VIEW_LOGIN_HISTORY".equals(a.getAction()) && user.equals(a.getTargetId())));
  }

  @Test
  void anAdminWhoIsNotSuperadminCannotReadIt() throws Exception {
    mvc.perform(get("/admin/superadmin/insights/users/x/logins").with(as("admin")))
        .andExpect(status().isForbidden());
  }
}
