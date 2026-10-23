package es.construk.authserver.ops;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.service.GrantLifecycleService;
import io.micrometer.core.instrument.Metrics;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

class RetentionServiceUnitTest {
  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final PlatformTransactionManager tx = mock(PlatformTransactionManager.class);
  private final GrantLifecycleService grants = mock(GrantLifecycleService.class);

  @Test
  void disabledRunTouchesNothing() {
    var props = new RetentionProperties(false, null, null, null, null, null, null, null);
    new RetentionService(jdbc, tx, grants, props).scheduled();
    verifyNoInteractions(jdbc, tx);
  }

  @Test
  void failedRunIsCountedAndSwallowed() {
    when(tx.getTransaction(any())).thenThrow(new QueryTimeoutException("slow"));
    double before = Metrics.counter("auth.retention.failures").count();
    var props = new RetentionProperties(null, null, null, null, null, null, null, null);
    assertDoesNotThrow(() -> new RetentionService(jdbc, tx, grants, props).scheduled());
    assertEquals(before + 1, Metrics.counter("auth.retention.failures").count());
  }

  @Test
  void explicitWindowsAreKept() {
    var day = Duration.ofDays(1);
    var props =
        new RetentionProperties(
            true, 50, 3, Duration.ofHours(2), day, day, day, Duration.ofDays(40));
    assertEquals(50, props.batchSize());
    assertEquals(3, props.maxBatchesPerRun());
    assertEquals(Duration.ofHours(2), props.grace());
    assertEquals(day, props.outboxDead());
    assertEquals(Duration.ofDays(40), props.auditLog());
  }

  @Test
  void defaultsAreTheDocumentedWindows() {
    var props = new RetentionProperties(null, null, null, null, null, null, null, null);
    assertTrue(props.enabled());
    assertEquals(500, props.batchSize());
    assertEquals(20, props.maxBatchesPerRun());
    assertEquals(Duration.ofDays(7), props.grace());
    assertEquals(Duration.ofDays(365), props.auditLog());
    assertThrows(
        IllegalArgumentException.class,
        () -> new RetentionProperties(true, 10_001, 1, null, null, null, null, null));
    assertThrows(
        IllegalArgumentException.class,
        () -> new RetentionProperties(true, 10, 0, null, null, null, null, null));
  }
}
