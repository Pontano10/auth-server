package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.service.FederatedLogoutReplayStore;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.jdbc.Sql;
import org.springframework.transaction.support.TransactionOperations;

@Sql(statements = "CREATE TABLE IF NOT EXISTS oidc_federated_logout_replay ("
    + "id varchar(64) PRIMARY KEY, expires_at timestamp with time zone NOT NULL)")
class FederatedLogoutReplayStoreTest extends SecurityFlowTestSupport {
  @Autowired FederatedLogoutReplayStore store;
  @Autowired TransactionOperations transactions;

  @Test
  void commitsAnEventOnceAndKeepsProviderRegistrationsIndependent() {
    String id = UUID.randomUUID().toString();
    assertTrue(record("corp", id, false));
    assertFalse(record("corp", id, false));
    assertTrue(record("other", id, false));
  }

  @Test
  void aRolledBackRevocationLeavesTheEventAvailableForRetry() {
    String id = UUID.randomUUID().toString();
    assertTrue(record("corp", id, true));
    assertTrue(record("corp", id, false));
  }

  private boolean record(String provider, String id, boolean rollback) {
    return Boolean.TRUE.equals(transactions.execute(status -> {
      boolean recorded =
          store.record(provider, "https://idp.example.org", "rp", id, Instant.now().plusSeconds(120));
      if (rollback) status.setRollbackOnly();
      return recorded;
    }));
  }
}
