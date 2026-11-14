package es.construk.authserver.bff;

import static org.junit.jupiter.api.Assertions.*;

import java.time.*;
import java.util.ArrayList;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class BffLoginTransactionsTest {
  private static final String SOURCE_A = "a".repeat(64);
  private static final String SOURCE_B = "b".repeat(64);

  @Test
  void transactionsAreSingleUseAndExpire() {
    var clock = new InMemoryBffSessionStoreTest.MutableClock(Instant.parse("2026-10-19T10:00:00Z"));
    var transactions = new InMemoryBffLoginTransactions(clock);
    var tx = new BffLoginTransactions.Transaction("s", "n", "v", "/r", false, clock.instant());
    assertEquals("Transaction[redacted]", tx.toString());
    String id = transactions.start(SOURCE_A, tx);
    assertEquals(tx, transactions.consume(id).orElseThrow());
    assertTrue(transactions.consume(id).isEmpty());
    assertTrue(transactions.consume(null).isEmpty());
    assertTrue(transactions.consume("short").isEmpty());
    assertTrue(transactions.consume("A".repeat(44)).isEmpty());

    String late = transactions.start(SOURCE_A, tx);
    clock.advance(Duration.ofSeconds(601));
    assertTrue(transactions.consume(late).isEmpty());
    String purged = transactions.start(SOURCE_A,
        new BffLoginTransactions.Transaction("s", "n", "v", "/r", false, clock.instant()));
    clock.advance(Duration.ofSeconds(601));
    transactions.purgeExpired();
    assertTrue(transactions.consume(purged).isEmpty());
  }

  @Test
  void sourceQuotaIsIndependentAndFreedByConsumeAndExpiry() {
    var clock = new InMemoryBffSessionStoreTest.MutableClock(Instant.parse("2026-10-19T10:00:00Z"));
    var transactions = new InMemoryBffLoginTransactions(clock);
    var tx = new BffLoginTransactions.Transaction("s", "n", "v", "/r", false, clock.instant());
    var ids = new ArrayList<String>();
    for (int i = 0; i < BffLoginTransactions.MAX_PENDING_PER_SOURCE; i++)
      ids.add(transactions.start(SOURCE_A, tx));
    assertTrue(assertThrows(BffLoginTransactions.CapacityExceededException.class,
        () -> transactions.start(SOURCE_A, tx)).sourceLimit());
    assertNotNull(transactions.start(SOURCE_B, tx));

    assertEquals(tx, transactions.consume(ids.get(0)).orElseThrow());
    assertNotNull(transactions.start(SOURCE_A, tx));
    clock.advance(BffLoginTransactions.LIFETIME.plusSeconds(1));
    assertNotNull(transactions.start(SOURCE_A,
        new BffLoginTransactions.Transaction("new", "n", "v", "/r", false, clock.instant())));
    assertThrows(IllegalArgumentException.class, () -> transactions.start(null, tx));
  }

  @Test
  void concurrentStartsCannotOverspendOneSourceQuota() throws Exception {
    var clock = new InMemoryBffSessionStoreTest.MutableClock(Instant.parse("2026-10-19T10:00:00Z"));
    var transactions = new InMemoryBffLoginTransactions(clock);
    var tx = new BffLoginTransactions.Transaction("s", "n", "v", "/r", false, clock.instant());
    try (var executor = Executors.newFixedThreadPool(8)) {
      var tasks = new ArrayList<Callable<Boolean>>();
      for (int i = 0; i < 100; i++)
        tasks.add(() -> {
          try {
            transactions.start(SOURCE_A, tx);
            return true;
          } catch (BffLoginTransactions.CapacityExceededException ex) {
            assertTrue(ex.sourceLimit());
            return false;
          }
        });
      int accepted = 0;
      for (var future : executor.invokeAll(tasks)) if (future.get(120, TimeUnit.SECONDS)) accepted++;
      assertEquals(BffLoginTransactions.MAX_PENDING_PER_SOURCE, accepted);
    }
  }
}
