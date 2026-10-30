package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.LinkedList;
import java.util.Queue;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class JdbcRateLimitStoreTest {
  private static final String DIGEST = "a".repeat(64);

  @Test
  void rejectsInvalidCapacityAndBucketInputsBeforeUsingTheDatabase() {
    var jdbc = new ScriptedJdbcTemplate();
    assertThrows(IllegalArgumentException.class, () -> new JdbcRateLimitStore(jdbc, 0));

    var store = new JdbcRateLimitStore(jdbc, 2);
    assertInvalid(store, null, 1, Duration.ofSeconds(1));
    assertInvalid(store, "g".repeat(64), 1, Duration.ofSeconds(1));
    assertInvalid(store, DIGEST, 0, Duration.ofSeconds(1));
    assertInvalid(store, DIGEST, Integer.MAX_VALUE, Duration.ofSeconds(1));
    assertInvalid(store, DIGEST, 1, Duration.ofSeconds(-1));
    assertInvalid(store, DIGEST, 1, Duration.ZERO);
    assertInvalid(store, DIGEST, 1, Duration.ofMillis(999));

    assertTrue(jdbc.queries.isEmpty());
  }

  @Test
  void insertsNewBucketsAndAllowsAnExistingBucketWithoutCapacityLock() {
    var jdbc = new ScriptedJdbcTemplate();
    jdbc.existsResults.addAll(List.of(false, false));
    jdbc.countResults.add(0);
    jdbc.upsertCount = 1;
    var store = new JdbcRateLimitStore(jdbc, 2);

    assertTrue(store.allow(DIGEST, 5, Duration.ofSeconds(60)));
    assertEquals(2, jdbc.existsCalls);
    assertTrue(jdbc.queries.stream().anyMatch(sql -> sql.contains("capacity_guard")));
    assertTrue(jdbc.queries.stream().anyMatch(sql -> sql.startsWith("DELETE FROM auth_rate_limit_bucket")));

    jdbc.queries.clear();
    jdbc.scenarioExistsCalls = 0;
    jdbc.existsResults.add(true);
    jdbc.upsertCount = 5;
    assertTrue(store.allow(DIGEST, 5, Duration.ofSeconds(60)));
    assertEquals(1, jdbc.existsCallsForCurrentScenario());
    assertFalse(jdbc.queries.stream().anyMatch(sql -> sql.contains("capacity_guard")));
  }

  @Test
  void deniesAtCapacityAndPreservesActiveBucketAndHandlesRacingBucketCreation() {
    var jdbc = new ScriptedJdbcTemplate();
    var store = new JdbcRateLimitStore(jdbc, 2);
    jdbc.existsResults.addAll(List.of(false, false));
    jdbc.countResults.add(2);
    assertFalse(store.allow(DIGEST, 5, Duration.ofSeconds(60)));
    assertFalse(jdbc.queries.stream().anyMatch(sql -> sql.startsWith("INSERT INTO auth_rate_limit_bucket")));

    jdbc.queries.clear();
    jdbc.existsResults.addAll(List.of(false, true));
    jdbc.upsertCount = 2;
    assertTrue(store.allow(DIGEST, 5, Duration.ofSeconds(60)));

    jdbc.existsResults.add(true);
    jdbc.upsertCount = 6;
    assertFalse(store.allow(DIGEST, 5, Duration.ofSeconds(60)));
    jdbc.existsResults.add(true);
    jdbc.upsertCount = null;
    assertFalse(store.allow(DIGEST, 5, Duration.ofSeconds(60)));
  }

  @Test
  void deniesNewBucketWhenCapacityCountIsUnavailable() {
    var jdbc = new ScriptedJdbcTemplate();
    jdbc.existsResults.addAll(List.of(false, false));
    jdbc.countResults.add(null);
    var store = new JdbcRateLimitStore(jdbc, 2);

    assertFalse(store.allow(DIGEST, 5, Duration.ofSeconds(60)));
    assertFalse(
        jdbc.queries.stream().anyMatch(sql -> sql.startsWith("INSERT INTO auth_rate_limit_bucket")));
  }

  @Test
  void reportsTrackedCountAndPurgesExpiredEntries() {
    var jdbc = new ScriptedJdbcTemplate();
    var store = new JdbcRateLimitStore(jdbc, 2);
    jdbc.countResults.add(null);
    assertEquals(0, store.trackedKeys());
    jdbc.countResults.add(7);
    assertEquals(7, store.trackedKeys());
    store.purgeExpired();
    assertTrue(jdbc.queries.stream().anyMatch(sql -> sql.startsWith("DELETE FROM auth_rate_limit_bucket")));
  }

  private static void assertInvalid(
      JdbcRateLimitStore store, String key, int limit, Duration window) {
    assertThrows(IllegalArgumentException.class, () -> store.allow(key, limit, window));
  }

  private static final class ScriptedJdbcTemplate extends JdbcTemplate {
    private final List<String> queries = new ArrayList<>();
    private final Queue<Boolean> existsResults = new ArrayDeque<>();
    private final Queue<Integer> countResults = new LinkedList<>();
    private Integer upsertCount;
    private int existsCalls;
    private int scenarioExistsCalls;

    @Override
    public <T> T queryForObject(String sql, Class<T> requiredType, Object... args) {
      queries.add(sql);
      if (sql.startsWith("SELECT EXISTS")) {
        existsCalls++;
        scenarioExistsCalls++;
        return requiredType.cast(existsResults.remove());
      }
      if (sql.startsWith("SELECT capacity_key")) return requiredType.cast(1);
      if (sql.startsWith("INSERT INTO auth_rate_limit_bucket"))
        return requiredType.cast(upsertCount);
      throw new AssertionError("Unexpected query: " + sql);
    }

    @Override
    public <T> T queryForObject(String sql, Class<T> requiredType) {
      queries.add(sql);
      if (sql.startsWith("SELECT capacity_key")) return requiredType.cast(1);
      if (sql.startsWith("SELECT COUNT(*)")) return requiredType.cast(countResults.remove());
      throw new AssertionError("Unexpected query: " + sql);
    }

    @Override
    public int update(String sql) {
      queries.add(sql);
      return 1;
    }

    @Override
    public int update(String sql, Object... args) {
      queries.add(sql);
      return 1;
    }

    int existsCallsForCurrentScenario() {
      return scenarioExistsCalls;
    }
  }
}
