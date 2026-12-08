package es.construk.authserver.ops;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * AR-8: rastro de las cuentas borradas. {@code enabled} guarda una copia global (solo
 * superadministración) de toda cuenta borrada durante {@code retention}; cada aplicación puede
 * activarlo aparte con su propio plazo. {@code maxRows} limita los accesos copiados por origen.
 * Los plazos legales no se deciden aquí: los fija la gestoría o el asesor de protección de datos.
 */
@ConfigurationProperties("identity.erasure-trail")
public record ErasureTrailProperties(Boolean enabled, Duration retention, Integer maxRows) {
  public ErasureTrailProperties {
    enabled = enabled != null && enabled;
    retention = retention == null ? Duration.ofDays(365) : retention;
    maxRows = maxRows == null ? 5000 : maxRows;
    if (retention.compareTo(Duration.ofDays(30)) < 0 || retention.compareTo(Duration.ofDays(3650)) > 0)
      throw new IllegalArgumentException(
          "identity.erasure-trail.retention must be between 30 and 3650 days");
    if (maxRows < 1 || maxRows > 50_000)
      throw new IllegalArgumentException("identity.erasure-trail.max-rows must be between 1 and 50000");
  }

  /** Días del plazo global, para la política de una aplicación sin plazo propio. */
  public int retentionDays() {
    return (int) retention.toDays();
  }
}
