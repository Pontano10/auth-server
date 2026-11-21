package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.ops.RetentionProperties;
import es.construk.authserver.ops.RetentionService;
import es.construk.authserver.jpa.entity.ServiceAccessToken;
import es.construk.authserver.service.GrantLifecycleService;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.test.context.jdbc.Sql;

@Sql(
    statements = {
        "CREATE TABLE IF NOT EXISTS oidc_client_assertion_replay ("
            + "id varchar(64) NOT NULL PRIMARY KEY, client_id varchar(100) NOT NULL, "
            + "expires_at timestamp with time zone NOT NULL)",
        "CREATE TABLE IF NOT EXISTS oidc_federated_logout_replay ("
            + "id varchar(64) PRIMARY KEY, expires_at timestamp with time zone NOT NULL)",
        // Same shape as OidcComplianceTest: both share the in-memory database, so whichever runs
        // first creates the table for the other.
        "CREATE TABLE IF NOT EXISTS oidc_pushed_authorization_request ("
            + "id varchar(64) PRIMARY KEY, client_id varchar(100) NOT NULL,"
            + "request_parameters text NOT NULL, created_at timestamp with time zone NOT NULL,"
            + "expires_at timestamp with time zone NOT NULL, consumed_at timestamp with time zone)"
    })
class RetentionServiceTest extends BrowserSessionTestSupport {
  @Autowired RetentionService retention;
  @Autowired PlatformTransactionManager transactions;
  @Autowired GrantLifecycleService grants;

  @Test
  void purgesFamiliesOnlyAfterGraceAndRerunIsIdempotent() throws Exception {
    var f = fixture(false);
    var expired = exchange(f);
    var g = fixture(false);
    var recent = exchange(g);
    String old = family(expired);
    String kept = family(recent);
    backdateFamily(old, Duration.ofDays(8));
    backdateFamily(kept, Duration.ofDays(1));

    retention.run();

    assertEquals(0, count("select count(*) from oidc_token_family where id=?", old));
    assertEquals(0, count("select count(*) from oidc_token where family_id=?", old));
    assertEquals(1, count("select count(*) from oidc_token_family where id=?", kept));
    assertTrue(count("select count(*) from oidc_token where family_id=?", kept) > 0);
    // Inside the grace window a replayed refresh still finds its family and is refused.
    assertThrows(OAuthJsonException.class, () -> refresh(g, recent));

    Map<String, Integer> again = retention.run();
    assertEquals(0, again.getOrDefault("oidc_token_family", 0));
    assertEquals(1, count("select count(*) from oidc_token_family where id=?", kept));
  }

  @Test
  void purgesUnusedRegistrationRequestsButKeepsConsumedOnes() throws Exception {
    var f = fixture(false);
    Long appId = f.client().getApp().getId();
    Instant old = Instant.now().minus(Duration.ofDays(3));
    String unused = java.util.UUID.randomUUID().toString();
    String consumed = java.util.UUID.randomUUID().toString();
    for (String id : java.util.List.of(unused, consumed))
      jdbc.update(
          "insert into oidc_registration_request (id, app_id, email_hash, secret_hash, attempts,"
              + " created_at, expires_at, consumed_at, terms_version) values (?,?,?,?,0,?,?,?,?)",
          id,
          appId,
          "h",
          "s",
          Timestamp.from(old),
          Timestamp.from(old),
          id.equals(consumed) ? Timestamp.from(old) : null,
          "v1");

    retention.run();

    assertEquals(0, count("select count(*) from oidc_registration_request where id=?", unused));
    assertEquals(1, count("select count(*) from oidc_registration_request where id=?", consumed));
  }

  @Test
  void keepsPendingOutboxAndRemovesFinishedEventsPastTheirWindow() {
    Instant now = Instant.now();
    String delivered = outbox("DELIVERED", now.minus(Duration.ofDays(8)));
    String fresh = outbox("DELIVERED", now.minus(Duration.ofDays(1)));
    String dead = outbox("DEAD", now.minus(Duration.ofDays(31)));
    String pending = outbox("PENDING", null);
    jdbc.update(
        "update identity_outbox set created_at=? where id=?",
        Timestamp.from(now.minus(Duration.ofDays(400))),
        pending);

    retention.run();

    assertEquals(0, count("select count(*) from identity_outbox where id=?", delivered));
    assertEquals(0, count("select count(*) from identity_outbox where id=?", dead));
    assertEquals(1, count("select count(*) from identity_outbox where id=?", fresh));
    assertEquals(1, count("select count(*) from identity_outbox where id=?", pending));
  }

  @Test
  void removesExpiredMachineAccessTokensAfterTheConfiguredGraceWindow() throws Exception {
    var f = fixture(false);
    var serviceToken = new ServiceAccessToken();
    serviceToken.setClient(f.client());
    serviceToken.setAccessToken(
        es.construk.authserver.util.TokenDigests.digest(SecurityFlowTestSupport.randomCredential()));
    serviceToken.setScopes("api.read");
    serviceToken.setAudience("test-api");
    serviceToken.setExpiresAt(Instant.EPOCH);
    serviceToken.setAccessTokenFormat(AccessTokenFormat.OPAQUE);
    serviceTokens.saveAndFlush(serviceToken);

    Map<String, Integer> removed = retention.run();

    assertEquals(0, count("select count(*) from oidc_service_access_token where id=?", serviceToken.getId()));
    assertTrue(removed.getOrDefault("oidc_service_access_token", 0) >= 1);
  }

  @Test
  void retentionRemovesExpiredClientAssertionReplayIds() throws Exception {
    var f = fixture(false);
    String expiredId = UUID.randomUUID().toString().replace("-", "");
    String freshId = UUID.randomUUID().toString().replace("-", "");
    jdbc.update(
        "insert into oidc_client_assertion_replay (id, client_id, expires_at) values (?, ?, ?)",
        expiredId,
        f.client().getClientId(),
        Timestamp.from(Instant.now().minusSeconds(1)));
    jdbc.update(
        "insert into oidc_client_assertion_replay (id, client_id, expires_at) values (?, ?, ?)",
        freshId,
        f.client().getClientId(),
        Timestamp.from(Instant.now().plusSeconds(60)));

    var deleted = retention.run();

    // Other test classes may leave replay IDs that expired while the suite was running.
    assertTrue(deleted.getOrDefault("oidc_client_assertion_replay", 0) >= 1);
    assertEquals(0, count("select count(*) from oidc_client_assertion_replay where id=?", expiredId));
    assertEquals(1, count("select count(*) from oidc_client_assertion_replay where id=?", freshId));
  }

  @Test
  void retentionRemovesExpiredFederatedLogoutEvents() {
    String expiredId = UUID.randomUUID().toString();
    String freshId = UUID.randomUUID().toString();
    String insert = "insert into oidc_federated_logout_replay (id, expires_at) values (?, ?)";
    jdbc.update(insert, expiredId, Timestamp.from(Instant.now().minusSeconds(1)));
    jdbc.update(insert, freshId, Timestamp.from(Instant.now().plusSeconds(60)));

    retention.run();

    String countEvents = "select count(*) from oidc_federated_logout_replay where id=?";
    assertEquals(0, count(countEvents, expiredId));
    assertEquals(1, count(countEvents, freshId));
  }

  @Test
  void auditAndLoginEventsAreDeletedInBoundedBatches() {
    String user = "ret-" + UUID.randomUUID();
    Timestamp ancient = Timestamp.from(Instant.now().minus(Duration.ofDays(400)));
    for (int i = 0; i < 5; i++) {
      jdbc.update(
          "insert into oidc_auth_login_event (user_id, kind, success, created_at) values"
              + " (?, 'PASSWORD', true, ?)",
          user,
          ancient);
    }
    String audit = UUID.randomUUID().toString();
    jdbc.update(
        "insert into audit_log (id, action, actor, created_at, target_type) values"
            + " (?, 'TEST', 'retention', ?, 'TEST')",
        audit,
        ancient);
    var limited =
        new RetentionService(
            jdbc,
            transactions,
            grants,
            new RetentionProperties(true, 2, 2, null, null, null, null, null));

    limited.run();
    assertEquals(
        1, count("select count(*) from oidc_auth_login_event where user_id=?", user));
    limited.run();
    assertEquals(
        0, count("select count(*) from oidc_auth_login_event where user_id=?", user));
    assertEquals(0, count("select count(*) from audit_log where id=?", audit));
  }

  @Test
  void theIpOfOldSuccessfulLoginsIsEmptiedButTheHashesStay() {
    String user = "ret-" + UUID.randomUUID();
    Timestamp ancient = Timestamp.from(Instant.now().minus(Duration.ofDays(400)));
    jdbc.update(
        "insert into oidc_auth_success_login (user_id, client_id, ip_hash, ua_hash, ip_address,"
            + " user_agent, \"at\") values (?, 'web', ?, ?, '203.0.113.9', 'Firefox/130', ?)",
        user, new byte[] {1}, new byte[] {2}, ancient);
    jdbc.update(
        "insert into oidc_auth_success_login (user_id, client_id, ip_address, \"at\")"
            + " values (?, 'web', '203.0.113.10', CURRENT_TIMESTAMP)",
        user);

    retention.run();

    assertEquals(
        1,
        count("select count(*) from oidc_auth_success_login where user_id=? and ip_address is null"
            + " and user_agent is null and ua_hash is not null", user));
    assertEquals(
        1,
        count("select count(*) from oidc_auth_success_login where user_id=?"
            + " and ip_address='203.0.113.10'", user));
  }

  @Test
  void rejectsUnsafeWindows() {
    assertThrows(
        IllegalArgumentException.class,
        () -> new RetentionProperties(true, 0, 1, null, null, null, null, null));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            new RetentionProperties(
                true, 10, 1, Duration.ofMinutes(5), null, null, null, null));
    assertThrows(
        IllegalArgumentException.class,
        () -> new RetentionProperties(true, 10, 1, null, null, null, null, Duration.ofDays(1)));
  }

  private void backdateFamily(String family, Duration age) {
    Timestamp at = Timestamp.from(Instant.now().minus(age));
    jdbc.update(
        "update oidc_token_family set expires_at=?, refresh_expires_at=? where id=?",
        at,
        at,
        family);
  }

  private String outbox(String status, Instant completedAt) {
    String id = UUID.randomUUID().toString();
    Timestamp now = Timestamp.from(Instant.now());
    jdbc.update(
        "insert into identity_outbox (id, event_key, event_type, payload, erase_on_completion,"
            + " status, attempts, created_at, available_at, completed_at) values (?, ?, 'TEST', '{}',"
            + " false, ?, 0, ?, ?, ?)",
        id,
        "retention-" + id,
        status,
        now,
        now,
        completedAt == null ? null : Timestamp.from(completedAt));
    return id;
  }

  private int count(String sql, String arg) {
    return jdbc.queryForObject(sql, Integer.class, arg);
  }
}
