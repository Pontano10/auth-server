package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.sql.ResultSet;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/** Branch coverage of the JDBC rate-limit store without a database (the SQL runs in PostgreSQL tests). */
class JdbcRateLimitStoreUnitTest {
  private static final String KEY = "a".repeat(64);

  private static JdbcTemplate template(boolean exists, Integer bucketCount) {
    var jdbc = mock(JdbcTemplate.class);
    when(jdbc.queryForObject(startsWith("SELECT EXISTS"), eq(Boolean.class), any(Object[].class)))
        .thenReturn(exists);
    when(jdbc.queryForObject(startsWith("SELECT capacity_key"), eq(Integer.class))).thenReturn(1);
    when(jdbc.queryForObject(eq("SELECT COUNT(*) FROM auth_rate_limit_bucket"), eq(Integer.class)))
        .thenReturn(bucketCount);
    return jdbc;
  }

  @Test
  void allowReportsTheCountAgainstTheLimitAndFailsClosedWithoutARow() {
    var jdbc = template(true, 0);
    var store = new JdbcRateLimitStore(jdbc);
    when(jdbc.queryForObject(contains("RETURNING hit_count"), eq(Integer.class), any(Object[].class)))
        .thenReturn(2, 3, null);
    assertTrue(store.allow(KEY, 2, Duration.ofSeconds(60)));
    assertFalse(store.allow(KEY, 2, Duration.ofSeconds(60)));
    assertFalse(store.allow(KEY, 2, Duration.ofSeconds(60)));
  }

  @Test
  void aNewBucketIsRefusedWhenTheTableIsFullOrTheCountIsMissing() {
    var full = new JdbcRateLimitStore(template(false, 1), 1);
    assertFalse(full.allow(KEY, 2, Duration.ofSeconds(60)));
    var decision = full.check(KEY, 2, Duration.ofSeconds(60));
    assertFalse(decision.allowed());
    assertEquals(60, decision.retryAfterSeconds());
    var unknown = new JdbcRateLimitStore(template(false, null), 5);
    assertFalse(unknown.allow(KEY, 2, Duration.ofSeconds(60)));
  }

  @Test
  void aBucketCreatedByAConcurrentCallerIsReusedAfterTheGuard() {
    var jdbc = mock(JdbcTemplate.class);
    when(jdbc.queryForObject(startsWith("SELECT EXISTS"), eq(Boolean.class), any(Object[].class)))
        .thenReturn(false, true);
    when(jdbc.queryForObject(startsWith("SELECT capacity_key"), eq(Integer.class))).thenReturn(1);
    when(jdbc.queryForObject(contains("RETURNING hit_count"), eq(Integer.class), any(Object[].class)))
        .thenReturn(1);
    assertTrue(new JdbcRateLimitStore(jdbc).allow(KEY, 2, Duration.ofSeconds(60)));
    verify(jdbc, never()).queryForObject(eq("SELECT COUNT(*) FROM auth_rate_limit_bucket"), eq(Integer.class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void checkMapsRowsToDecisions() throws Exception {
    var jdbc = template(true, 0);
    var store = new JdbcRateLimitStore(jdbc);
    var mapper = ArgumentCaptor.forClass(RowMapper.class);
    when(jdbc.queryForObject(contains("retry_after_seconds"), mapper.capture(), any(Object[].class)))
        .thenReturn(null);
    assertFalse(store.check(KEY, 2, Duration.ofSeconds(60)).allowed());
    var row = mock(ResultSet.class);
    RowMapper<Object> rows = mapper.getValue();
    when(row.getInt("hit_count")).thenReturn(1);
    when(row.wasNull()).thenReturn(false);
    when(row.getLong("retry_after_seconds")).thenReturn(0L);
    var allowed = (JdbcRateLimitStore.Decision) rows.mapRow(row, 0);
    assertTrue(allowed.allowed());
    when(row.getInt("hit_count")).thenReturn(3);
    var limited = (JdbcRateLimitStore.Decision) rows.mapRow(row, 0);
    assertFalse(limited.allowed());
    assertEquals(1, limited.retryAfterSeconds());
    when(row.getLong("retry_after_seconds")).thenReturn(42L);
    assertEquals(42, ((JdbcRateLimitStore.Decision) rows.mapRow(row, 0)).retryAfterSeconds());
    when(row.wasNull()).thenReturn(true);
    assertFalse(((JdbcRateLimitStore.Decision) rows.mapRow(row, 0)).allowed());
  }

  @Test
  void resetDeletesOnlyTheNamedBucket() {
    var jdbc = template(true, 0);
    new JdbcRateLimitStore(jdbc).reset(KEY);
    verify(jdbc).update("DELETE FROM auth_rate_limit_bucket WHERE bucket_hash = ?", KEY);
  }

  @Test
  void inMemoryResetForgetsABucketAndSimplerStoresIgnoreIt() {
    var memory = new InMemoryRateLimitStore(() -> 0L);
    var minute = Duration.ofSeconds(60);
    assertTrue(memory.allow(KEY, 1, minute));
    assertFalse(memory.allow(KEY, 1, minute));
    memory.reset("b".repeat(64));
    assertFalse(memory.allow(KEY, 1, minute));
    memory.reset(KEY);
    assertTrue(memory.allow(KEY, 1, minute));

    RateLimitStore simple =
        new RateLimitStore() {
          @Override
          public boolean allow(String keyDigest, int limit, Duration window) {
            return false;
          }

          @Override
          public int trackedKeys() {
            return 0;
          }
        };
    simple.reset(KEY);
    var decision = simple.check(KEY, 1, minute);
    assertFalse(decision.allowed());
    assertEquals(60, decision.retryAfterSeconds());
  }

  @Test
  void invalidBucketsAndCapacitiesAreRejected() {
    var store = new JdbcRateLimitStore(template(true, 0));
    var minute = Duration.ofSeconds(60);
    assertThrows(IllegalArgumentException.class, () -> store.allow(null, 1, minute));
    assertThrows(IllegalArgumentException.class, () -> store.allow("short", 1, minute));
    assertThrows(IllegalArgumentException.class, () -> store.allow(KEY, 0, minute));
    assertThrows(IllegalArgumentException.class, () -> store.allow(KEY, Integer.MAX_VALUE, minute));
    assertThrows(IllegalArgumentException.class, () -> store.allow(KEY, 1, Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> store.allow(KEY, 1, Duration.ofMillis(500)));
    assertThrows(IllegalArgumentException.class, () -> new JdbcRateLimitStore(mock(JdbcTemplate.class), 0));
  }

  @Test
  void trackedKeysTreatsAMissingCountAsZero() {
    var jdbc = template(true, null);
    assertEquals(0, new JdbcRateLimitStore(jdbc).trackedKeys());
    when(jdbc.queryForObject(eq("SELECT COUNT(*) FROM auth_rate_limit_bucket"), eq(Integer.class)))
        .thenReturn(7);
    var store = new JdbcRateLimitStore(jdbc);
    assertEquals(7, store.trackedKeys());
    store.purgeExpired();
    verify(jdbc).update(startsWith("DELETE FROM auth_rate_limit_bucket"));
  }
}
