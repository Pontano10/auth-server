package es.construk.authserver.bff;

import static org.junit.jupiter.api.Assertions.*;

import java.time.*;
import org.junit.jupiter.api.Test;

class BffLoginTransactionsTest {
  @Test
  void transactionsAreSingleUseAndExpire() {
    var clock = new InMemoryBffSessionStoreTest.MutableClock(Instant.parse("2026-10-19T10:00:00Z"));
    var transactions = new InMemoryBffLoginTransactions(clock);
    var tx = new BffLoginTransactions.Transaction("s", "n", "v", "/r", false, clock.instant());
    assertEquals("Transaction[redacted]", tx.toString());
    String id = transactions.start(tx);
    assertEquals(tx, transactions.consume(id).orElseThrow());
    assertTrue(transactions.consume(id).isEmpty());
    assertTrue(transactions.consume(null).isEmpty());
    assertTrue(transactions.consume("short").isEmpty());
    assertTrue(transactions.consume("A".repeat(44)).isEmpty());

    String late = transactions.start(tx);
    clock.advance(Duration.ofSeconds(601));
    assertTrue(transactions.consume(late).isEmpty());
    String purged = transactions.start(
        new BffLoginTransactions.Transaction("s", "n", "v", "/r", false, clock.instant()));
    clock.advance(Duration.ofSeconds(601));
    transactions.purgeExpired();
    assertTrue(transactions.consume(purged).isEmpty());
  }
}
