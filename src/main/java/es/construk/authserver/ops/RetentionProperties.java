package es.construk.authserver.ops;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * OPS-04 retention windows. Session-model rows are kept for {@code grace} after their absolute
 * expiry, so a late refresh or replay still finds its family and is rejected as reuse.
 */
@ConfigurationProperties("retention")
public record RetentionProperties(
    Boolean enabled,
    Integer batchSize,
    Integer maxBatchesPerRun,
    Duration grace,
    Duration outboxDelivered,
    Duration outboxDead,
    Duration loginEvents,
    Duration auditLog) {
  public RetentionProperties {
    enabled = enabled == null || enabled;
    batchSize = batchSize == null ? 500 : batchSize;
    maxBatchesPerRun = maxBatchesPerRun == null ? 20 : maxBatchesPerRun;
    grace = grace == null ? Duration.ofDays(7) : grace;
    outboxDelivered = outboxDelivered == null ? Duration.ofDays(7) : outboxDelivered;
    outboxDead = outboxDead == null ? Duration.ofDays(30) : outboxDead;
    loginEvents = loginEvents == null ? Duration.ofDays(180) : loginEvents;
    auditLog = auditLog == null ? Duration.ofDays(365) : auditLog;
    if (batchSize < 1 || batchSize > 10_000)
      throw new IllegalArgumentException("retention.batch-size must be between 1 and 10000");
    if (maxBatchesPerRun < 1)
      throw new IllegalArgumentException("retention.max-batches-per-run must be positive");
    if (grace.compareTo(Duration.ofHours(1)) < 0)
      throw new IllegalArgumentException("retention.grace must be at least one hour");
    if (auditLog.compareTo(Duration.ofDays(30)) < 0)
      throw new IllegalArgumentException("retention.audit-log must be at least 30 days");
  }
}
