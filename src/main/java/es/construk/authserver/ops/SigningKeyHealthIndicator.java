package es.construk.authserver.ops;

import es.construk.authserver.jpa.repository.KeyRepository;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

/** Ready only with exactly one active, published signing key: what JwtService needs to sign. */
@Component("signingKey")
public class SigningKeyHealthIndicator implements HealthIndicator {
  private final KeyRepository keys;

  public SigningKeyHealthIndicator(KeyRepository keys) {
    this.keys = keys;
  }

  @Override
  public Health health() {
    var active = keys.findByActiveTrue();
    if (active.size() != 1) return Health.down().withDetail("activeKeys", active.size()).build();
    if (!active.getFirst().isPublished()) return Health.down().withDetail("published", false).build();
    return Health.up().build();
  }
}
