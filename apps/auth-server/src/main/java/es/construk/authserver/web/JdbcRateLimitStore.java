package es.construk.authserver.web;

import java.time.Duration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.annotation.Propagation;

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

  private final JdbcTemplate jdbc;
  private final int maxKeys;

  @Autowired
  public JdbcRateLimitStore(
      JdbcTemplate jdbc,
      @Value("${app.shared-state.rate-limit.max-keys:100000}") int maxKeys) {
    if (maxKeys < 1) throw new IllegalArgumentException("Rate-limit capacity must be positive");
    this.jdbc = jdbc;
    this.maxKeys = maxKeys;
  }

  public JdbcRateLimitStore(JdbcTemplate jdbc) {
    this(jdbc, 100_000);
  }

  @Override
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public boolean allow(String keyDigest, int limit, Duration window) {
    if (keyDigest == null
        || !keyDigest.matches("[0-9a-f]{64}")
        || limit < 1
        || limit == Integer.MAX_VALUE
        || window.isNegative()
        || window.isZero()
        || window.toSeconds() < 1)
      throw new IllegalArgumentException("Invalid rate-limit bucket");
    int seconds = Math.toIntExact(window.toSeconds());
    if (!exists(keyDigest)) {
      // Serialize only first-time bucket creation. The guard row keeps a flood of unique keys
      // from racing past the configured table bound; established buckets remain independent.
      jdbc.queryForObject(
          "SELECT capacity_key FROM auth_rate_limit_capacity_guard WHERE capacity_key = 1 FOR UPDATE",
          Integer.class);
      jdbc.update("DELETE FROM auth_rate_limit_bucket WHERE expires_at <= CURRENT_TIMESTAMP");
      if (!exists(keyDigest)) {
        Integer bucketCount =
            jdbc.queryForObject("SELECT COUNT(*) FROM auth_rate_limit_bucket", Integer.class);
        // Fail closed if the driver returns no row value; never auto-unbox a nullable count.
        if (bucketCount == null || bucketCount >= maxKeys) return false;
      }
    }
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

  private boolean exists(String keyDigest) {
    return Boolean.TRUE.equals(
        jdbc.queryForObject(
            "SELECT EXISTS (SELECT 1 FROM auth_rate_limit_bucket "
                + "WHERE bucket_hash = ? AND expires_at > CURRENT_TIMESTAMP)",
            Boolean.class,
            keyDigest));
  }

  @Override
  public int trackedKeys() {
    Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM auth_rate_limit_bucket", Integer.class);
    return count == null ? 0 : count;
  }

  @Scheduled(initialDelay = 60_000, fixedDelay = 60_000)
  @Transactional
  public void purgeExpired() {
    jdbc.update("DELETE FROM auth_rate_limit_bucket WHERE expires_at <= CURRENT_TIMESTAMP");
  }
}
