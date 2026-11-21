package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.jpa.repository.OperationalLockRepository;
import es.construk.authserver.data.request.KeyCreateRequest;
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
      "sendmail.smtp.host=127.0.0.1",
      "sendmail.smtp.username=test",
      "sendmail.smtp.password=test",
      "logging.level.root=WARN"
    })
class OperationsEndpointsTest {
  @MockitoBean EmailClient mail;
  @LocalServerPort int port;
  @LocalManagementPort int managementPort;
  @Autowired KeyRepository keys;
  @Autowired es.construk.authserver.security.KeyEncryptionService encryption;
  @Autowired OperationalLockRepository operationalLocks;
  @Autowired es.construk.authserver.service.AdminKeyService keyService;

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

    var malformed = new Key();
    malformed.setKid("ops-test-malformed");
    malformed.setAlg("RS256");
    malformed.setPublicPem("public");
    malformed.setPrivatePem(encryption.encrypt("private"));
    malformed.setActive(true);
    malformed.setPublished(true);
    keys.save(malformed);
    assertEquals(503, get(managementPort, "/actuator/health/readiness").statusCode());

    keys.deleteAll();
    if (!operationalLocks.existsById("signing_keys"))
      operationalLocks.save(new es.construk.authserver.jpa.entity.OperationalLock("signing_keys"));
    try {
      keyService.create(new KeyCreateRequest("RS256", true, true));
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

  /** Simulated security events reach every series the alert rules use, without identities. */
  @Test
  void alertRulesOnlyUseExportedBoundedMetrics() throws Exception {
    es.construk.authserver.ops.AuthMetrics.factor("PASSWORD", false, "LOCKED");
    es.construk.authserver.ops.AuthMetrics.factor("MFA", false, "MFA_CODE_MISMATCH");
    es.construk.authserver.ops.AuthMetrics.factor("unexpected-user-input", true, null);
    es.construk.authserver.ops.AuthMetrics.refreshReuse();
    es.construk.authserver.ops.AuthMetrics.rateLimited("/login");
    es.construk.authserver.ops.AuthMetrics.outboxHandlerFailure();
    // The CORS counter is created on first use; warm it so the test passes on its own too.
    es.construk.authserver.ops.AuthMetrics.corsRejected(true);
    String scrape = get(managementPort, "/actuator/prometheus").body();
    assertTrue(scrape.contains("auth_login_factor_total{factor=\"PASSWORD\",outcome=\"locked\""));
    assertTrue(scrape.contains("factor=\"OTHER\""), "unknown kinds collapse into one series");
    assertFalse(scrape.contains("unexpected-user-input"));

    var alertRules = java.nio.file.Path.of("deploy/monitoring/alerts.yml");
    if (!java.nio.file.Files.isRegularFile(alertRules))
      alertRules = java.nio.file.Path.of("../../deploy/monitoring/alerts.yml");
    String rules = java.nio.file.Files.readString(alertRules);
    var names = java.util.regex.Pattern.compile("\\b(auth_[a-z_]+)").matcher(rules);
    int checked = 0;
    while (names.find()) {
      assertTrue(scrape.contains(names.group(1)), names.group(1) + " is exported");
      checked++;
    }
    assertTrue(checked >= 8);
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
