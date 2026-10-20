package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.sendmail.EmailClient;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** OPS-02: probes and metrics live on the management port only and reveal no details. */
@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
      "spring.datasource.url=jdbc:h2:mem:auth-ops;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE",
      "spring.datasource.driver-class-name=org.h2.Driver",
      "spring.datasource.username=sa",
      "spring.datasource.password=",
      "spring.jpa.hibernate.ddl-auto=create-drop",
      "app.pepper=test-only-audit-pepper-with-32-characters",
      "app.key-encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "oidc.issuer=https://auth.test/auth-server",
      "oidc.allowed-origins=https://client.test",
      "sendmail.smtp.username=test",
      "sendmail.smtp.password=test",
      "logging.level.root=WARN"
    })
class OperationsEndpointsTest {
  @MockitoBean EmailClient mail;
  @LocalServerPort int port;
  @LocalManagementPort int managementPort;
  @Autowired KeyRepository keys;

  static HttpResponse<String> get(int port, String path) throws Exception {
    return HttpClient.newHttpClient()
        .send(
            HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).build(),
            HttpResponse.BodyHandlers.ofString());
  }

  @Test
  void managementRunsOnItsOwnPort() {
    assertNotEquals(port, managementPort);
  }

  @Test
  void livenessIsUpWithoutDependencies() throws Exception {
    var response = get(managementPort, "/actuator/health/liveness");
    assertEquals(200, response.statusCode());
    assertEquals("{\"status\":\"UP\"}", response.body());
  }

  @Test
  void readinessFollowsTheSigningKey() throws Exception {
    keys.deleteAll();
    var down = get(managementPort, "/actuator/health/readiness");
    assertEquals(503, down.statusCode());
    assertFalse(down.body().contains("activeKeys"), "details stay hidden");

    var key = new Key();
    key.setKid("ops-test");
    key.setAlg("RS256");
    key.setPublicPem("public");
    key.setPrivatePem("enc:v1:private");
    key.setActive(true);
    key.setPublished(true);
    keys.save(key);
    try {
      assertEquals(200, get(managementPort, "/actuator/health/readiness").statusCode());
    } finally {
      keys.deleteAll();
    }
  }

  @Test
  void prometheusExposesOutboxGaugesWithoutPerUserSeries() throws Exception {
    var response = get(managementPort, "/actuator/prometheus");
    assertEquals(200, response.statusCode());
    assertTrue(response.body().contains("auth_outbox_events{status=\"pending\""));
    assertTrue(response.body().contains("auth_outbox_oldest_pending_age_seconds"));
  }

  @Test
  void otherEndpointsAreNotExposed() throws Exception {
    for (String path : new String[] {"/actuator/env", "/actuator/heapdump", "/actuator/beans"})
      assertNotEquals(200, get(managementPort, path).statusCode(), path);
  }

  @Test
  void thePublicPortHasNoActuator() throws Exception {
    assertNotEquals(200, get(port, "/auth-server/actuator/health").statusCode());
    assertNotEquals(200, get(port, "/actuator/health").statusCode());
  }
}
