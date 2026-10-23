package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.sendmail.EmailClient;
import es.construk.authserver.web.RateLimitStore;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** SEC-01: the limiter key follows X-Forwarded-For only when it comes from a trusted proxy. */
class TrustedProxyTest {
  static final String DB = "spring.datasource.url=jdbc:h2:mem:auth-proxy-";

  /** Sends 21 login attempts from loopback, each claiming a different forwarded client. */
  static int lastStatus(int port) throws Exception {
    var client = HttpClient.newHttpClient();
    int status = 0;
    for (int i = 0; i < 21; i++) {
      var request =
          HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth-server/login"))
              .header("Content-Type", "application/x-www-form-urlencoded")
              .header("X-Forwarded-For", "198.51.100." + i)
              .POST(HttpRequest.BodyPublishers.ofString("username=user" + i + "&password=x"))
              .build();
      status = client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }
    return status;
  }

  @Nested
  @SpringBootTest(
      webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
      properties = {
        DB + "untrusted;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE",
        "sendmail.smtp.host=127.0.0.1",
        "server.tomcat.remoteip.internal-proxies=(?!)"
      })
  class WithoutTrustedProxies extends Common {
    @Test
    void forgedForwardedForDoesNotChangeTheKey() throws Exception {
      int status = lastStatus(port);
      assertEquals(21, rateLimits.trackedKeys());
      assertEquals(429, status);
    }
  }

  @Nested
  @SpringBootTest(
      webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
      properties = {
        DB + "trusted;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE",
        "sendmail.smtp.host=127.0.0.1",
        "server.tomcat.remoteip.internal-proxies=127\\.0\\.0\\.1"
      })
  class BehindATrustedProxy extends Common {
    @Test
    void distinctForwardedClientsHaveDistinctCounters() throws Exception {
      int status = lastStatus(port);
      assertNotEquals(429, status);
      assertEquals(42, rateLimits.trackedKeys());
    }
  }

  @org.springframework.test.context.TestPropertySource(
      properties = {
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "app.pepper=test-only-audit-pepper-with-32-characters",
        "app.key-encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "server.servlet.context-path=/auth-server",
        "server.forward-headers-strategy=native",
        "oidc.issuer=https://auth.test/auth-server",
        "oidc.allowed-origins=https://client.test",
        "sendmail.smtp.username=test",
        "sendmail.smtp.password=test",
        "logging.level.root=WARN"
      })
  abstract static class Common {
    @MockitoBean EmailClient mail;
    @LocalServerPort int port;
    @Autowired RateLimitStore rateLimits;
  }
}
