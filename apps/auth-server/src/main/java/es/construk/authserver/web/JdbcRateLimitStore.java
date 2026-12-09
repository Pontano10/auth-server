package es.construk.authserver.web;

import java.time.Duration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionOperations;

/** Atomic PostgreSQL fixed-window counters; database errors propagate and never fall back locally. */
@Component
@ConditionalOnProperty(
    name = "app.shared-state.mode", havingValue = "jdbc", matchIfMissing = true)
public class JdbcRateLimitStore implements RateLimitStore {
  private static final String UPSERT =
      "INSERT INTO auth_rate_limit_bucket (bucket_hash, window_started_at, hit_count, expires_at) "
          + "VALUES (?, CURRENT_TIMESTAMP, 1, CURRENT_TIMESTAMP + (? * INTERVAL '1 second')) "
          + "ON CONFLICT (bucket_hash) DO UPDATE SET "
          + "window_started_at = CASE WHEN auth_rate_limit_bucket.window_started_at "
          + "<= CURRENT_TIMESTAMP - (? * INTERVAL '1 second') THEN CURRENT_TIMESTAMP "
          + "ELSE auth_rate_limit_bucket.window_started_at END, "
          + "hit_count = CASE WHEN auth_rate_limit_bucket.window_started_at "
          + "<= CURRENT_TIMESTAMP - (? * INTERVAL '1 second') THEN 1 "
          + "ELSE LEAST(auth_rate_limit_bucket.hit_count + 1, ?) END, "
          + "expires_at = CASE WHEN auth_rate_limit_bucket.window_started_at "
          + "<= CURRENT_TIMESTAMP - (? * INTERVAL '1 second') "
          + "THEN CURRENT_TIMESTAMP + (? * INTERVAL '1 second') "
          + "ELSE auth_rate_limit_bucket.expires_at END RETURNING hit_count";
  private static final String UPSERT_WITH_RETRY_AFTER =
      UPSERT.substring(0, UPSERT.lastIndexOf(" RETURNING hit_count"))
          + " RETURNING hit_count, GREATEST(1, "
          + "CEIL(EXTRACT(EPOCH FROM (expires_at - CURRENT_TIMESTAMP))))::bigint "
          + "AS retry_after_seconds";

  private final JdbcTemplate jdbc;
  private final TransactionOperations ownTransaction;
  private final int maxKeys;

  /**
   * Counters commit on their own (a rejected request still counts) and run on the independent
   * write pool, so a caller that already holds a main-pool connection never waits for a second one.
   */
  @Autowired
  public JdbcRateLimitStore(
      IndependentWriteConnections writes,
      @Value("${app.shared-state.rate-limit.max-keys:100000}") int maxKeys) {
    if (maxKeys < 1) throw new IllegalArgumentException("Rate-limit capacity must be positive");
    this.jdbc = writes.jdbc();
    this.ownTransaction = writes.transactions();
    this.maxKeys = maxKeys;
  }

  public JdbcRateLimitStore(JdbcTemplate jdbc, int maxKeys) {
    this(new IndependentWriteConnections(jdbc), maxKeys);
  }

  public JdbcRateLimitStore(JdbcTemplate jdbc) {
    this(jdbc, 100_000);
  }

  @Override
  public boolean allow(String keyDigest, int limit, Duration window) {
    int seconds = validate(keyDigest, limit, window);
    return Boolean.TRUE.equals(ownTransaction.execute(status -> allowNow(keyDigest, limit, seconds)));
  }

  private boolean allowNow(String keyDigest, int limit, int seconds) {
    if (!prepareBucket(keyDigest)) return false;
    Integer count =
        jdbc.queryForObject(
            UPSERT,
            Integer.class,
            keyDigest,
            seconds,
            seconds,
            seconds,
            limit + 1,
            seconds,
            seconds);
    return count != null && count <= limit;
  }

  @Override
  public Decision check(String keyDigest, int limit, Duration window) {
    int seconds = validate(keyDigest, limit, window);
    return ownTransaction.execute(status -> checkNow(keyDigest, limit, seconds));
  }

  private Decision checkNow(String keyDigest, int limit, int seconds) {
    if (!prepareBucket(keyDigest)) return new Decision(false, seconds);
    Decision decision =
        jdbc.queryForObject(
            UPSERT_WITH_RETRY_AFTER,
            (result, rowNum) -> {
              int count = result.getInt("hit_count");
              if (result.wasNull()) return new Decision(false, seconds);
              long retryAfterSeconds = result.getLong("retry_after_seconds");
              return count <= limit
                  ? new Decision(true, 0)
                  : new Decision(false, Math.max(1, retryAfterSeconds));
            },
            keyDigest,
            seconds,
            seconds,
            seconds,
            limit + 1,
            seconds,
            seconds);
    return decision == null ? new Decision(false, seconds) : decision;
  }

  private int validate(String keyDigest, int limit, Duration window) {
    if (keyDigest == null
        || !keyDigest.matches("[0-9a-f]{64}")
        || limit < 1
        || limit == Integer.MAX_VALUE
        || window.isNegative()
        || window.isZero()
        || window.toSeconds() < 1)
      throw new IllegalArgumentException("Invalid rate-limit bucket");
    return Math.toIntExact(window.toSeconds());
  }

  private boolean prepareBucket(String keyDigest) {
    if (exists(keyDigest)) return true;
    // Serialize only first-time bucket creation. The guard row keeps a flood of unique keys
    // from racing past the configured table bound; established buckets remain independent.
    jdbc.queryForObject(
        "SELECT capacity_key FROM auth_rate_limit_capacity_guard WHERE capacity_key = 1 FOR UPDATE",
        Integer.class);
    jdbc.update("DELETE FROM auth_rate_limit_bucket WHERE expires_at <= CURRENT_TIMESTAMP");
    if (exists(keyDigest)) return true;
    Integer bucketCount =
        jdbc.queryForObject("SELECT COUNT(*) FROM auth_rate_limit_bucket", Integer.class);
    // Fail closed if the driver returns no row value; never auto-unbox a nullable count.
    return bucketCount != null && bucketCount < maxKeys;
  }

  private boolean exists(String keyDigest) {
    return Boolean.TRUE.equals(
        jdbc.queryForObject(
            "SELECT EXISTS (SELECT 1 FROM auth_rate_limit_bucket "
                + "WHERE bucket_hash = ? AND expires_at > CURRENT_TIMESTAMP)",
            Boolean.class,
            keyDigest));
  }

  @Override
  public void reset(String keyDigest) {
    ownTransaction.executeWithoutResult(
        status -> jdbc.update("DELETE FROM auth_rate_limit_bucket WHERE bucket_hash = ?", keyDigest));
  }

  @Override
  public int trackedKeys() {
    Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM auth_rate_limit_bucket", Integer.class);
    return count == null ? 0 : count;
  }

  @Scheduled(initialDelay = 60_000, fixedDelay = 60_000)
  public void purgeExpired() {
    jdbc.update("DELETE FROM auth_rate_limit_bucket WHERE expires_at <= CURRENT_TIMESTAMP");
  }
}
