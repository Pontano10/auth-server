package es.construk.authserver.ops;

import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.service.IdTokenSigningAlgorithms;
import es.construk.authserver.security.KeyEncryptionService;
import java.util.HashSet;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

/**
 * Ready when a published, decryptable RS256 key remains active and every active algorithm has one
 * usable key. OIDC clients can select different signing algorithms; rotations are independent.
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
    var algorithms = new HashSet<String>();
    if (active.isEmpty()) return Health.down().withDetail("activeKeys", 0).build();
    for (var key : active) {
      if (!IdTokenSigningAlgorithms.SUPPORTED.contains(key.getAlg())
          || !algorithms.add(key.getAlg())) {
        return Health.down().withDetail("activeAlgorithms", algorithms).build();
      }
      if (!IdTokenSigningAlgorithms.isUsable(key, encryption))
        return Health.down().withDetail("usable", false).build();
    }
    if (!algorithms.contains("RS256"))
      return Health.down().withDetail("rs256Active", false).build();
    return Health.up().build();
  }
}
