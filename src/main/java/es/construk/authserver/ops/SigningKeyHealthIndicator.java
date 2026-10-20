package es.construk.authserver.ops;

import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.security.KeyEncryptionService;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

/**
 * Ready only with exactly one active, published signing key that the configured key encryption
 * keys can open: what JwtService needs to sign. A missing or wrong KEK (OPS-03) shows up here
 * before the first token request fails.
 */
@Component("signingKey")
public class SigningKeyHealthIndicator implements HealthIndicator {
  private final KeyRepository keys;
  private final KeyEncryptionService encryption;

  public SigningKeyHealthIndicator(KeyRepository keys, KeyEncryptionService encryption) {
    this.keys = keys;
    this.encryption = encryption;
  }

  @Override
  public Health health() {
    var active = keys.findByActiveTrue();
    if (active.size() != 1) return Health.down().withDetail("activeKeys", active.size()).build();
    var key = active.getFirst();
    if (!key.isPublished()) return Health.down().withDetail("published", false).build();
    try {
      encryption.decrypt(key.getPrivatePem());
    } catch (IllegalStateException ex) {
      return Health.down().withDetail("decryptable", false).build();
    }
    return Health.up().build();
  }
}
