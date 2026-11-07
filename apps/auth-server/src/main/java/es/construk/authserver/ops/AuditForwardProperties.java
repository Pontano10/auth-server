package es.construk.authserver.ops;

import java.net.URI;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * P2.4: optional delivery of audit events to an external collector (SIEM) over HTTP. Disabled
 * until {@code url} is set. The local {@code audit_log} stays the primary evidence.
 */
@ConfigurationProperties("audit.forward")
public record AuditForwardProperties(
    String url,
    String token,
    Integer batchSize,
    Duration timeout,
    Duration settle,
    Boolean allowInsecure) {
  public AuditForwardProperties {
    url = url == null ? "" : url.trim();
    token = token == null ? "" : token;
    batchSize = batchSize == null ? 200 : batchSize;
    timeout = timeout == null ? Duration.ofSeconds(10) : timeout;
    settle = settle == null ? Duration.ofSeconds(10) : settle;
    allowInsecure = allowInsecure != null && allowInsecure;
    if (batchSize < 1 || batchSize > 1000)
      throw new IllegalArgumentException("audit.forward.batch-size must be between 1 and 1000");
    if (timeout.isNegative() || timeout.isZero())
      throw new IllegalArgumentException("audit.forward.timeout must be positive");
    if (settle.isNegative())
      throw new IllegalArgumentException("audit.forward.settle must not be negative");
    if (!url.isEmpty()) {
      URI uri = URI.create(url);
      boolean https = "https".equalsIgnoreCase(uri.getScheme());
      boolean http = "http".equalsIgnoreCase(uri.getScheme());
      if (uri.getHost() == null || !(https || http))
        throw new IllegalArgumentException("audit.forward.url must be an http(s) URL");
      if (http && !allowInsecure)
        throw new IllegalArgumentException(
            "audit.forward.url must use https (audit.forward.allow-insecure=true only for tests)");
    }
  }

  public boolean enabled() {
    return !url.isEmpty();
  }
}
