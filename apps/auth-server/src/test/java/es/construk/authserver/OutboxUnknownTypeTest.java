package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.service.OutboxDispatcher;
import es.construk.authserver.service.OutboxStore;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

/**
 * During a rolling deploy or after a rollback an instance may claim an event of a type it does not
 * know (for example APP_USER_EVENT on the previous version). It must wait for an instance that
 * knows it, without spending attempts, instead of killing it; only a week-old orphan dies.
 */
class OutboxUnknownTypeTest extends SecurityFlowTestSupport {
  @Autowired OutboxStore store;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired OutboxEventRepository events;
  @Autowired org.springframework.transaction.support.TransactionTemplate tx;

  private String queue() {
    String key = "FUTURE_TYPE:" + UUID.randomUUID();
    tx.executeWithoutResult(s -> store.enqueue(key, "FUTURE_TYPE", "{}"));
    return events.findByEventKey(key).orElseThrow().getId();
  }

  private void due(String id) {
    jdbc.update(
        "update identity_outbox set available_at='2000-01-01 00:00:00', lease_until=null where id=?",
        id);
  }

  @Test
  void anUnknownTypeWaitsWithoutSpendingAttempts() {
    String id = queue();
    for (int i = 0; i < 12; i++) {
      due(id);
      dispatcher.dispatch();
    }
    var event = events.findById(id).orElseThrow();
    assertEquals("PENDING", event.getStatus());
    assertEquals(0, event.getAttempts());
    assertEquals(OutboxStore.UNKNOWN_EVENT, event.getLastError());
    assertTrue(event.getAvailableAt().isAfter(Instant.now().plusSeconds(60)), "waits a while");
  }

  @Test
  void aWeekOldOrphanIsFinallyGivenUp() {
    String id = queue();
    jdbc.update(
        "update identity_outbox set created_at=? where id=?",
        Timestamp.from(Instant.now().minusSeconds(8L * 86400)),
        id);
    due(id);
    dispatcher.dispatch();
    assertEquals("DEAD", events.findById(id).orElseThrow().getStatus());
  }
}
