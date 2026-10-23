package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;

import java.util.*;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

class PasskeyPropertiesTest {
  @Test
  void configurationIsBoundedAndThePolicyFingerprintIsStable() {
    var p = new PasskeyProperties();
    assertThrows(IllegalArgumentException.class, () -> p.setOrigins(null));
    p.validate();
    p.setEnabled(true);
    p.setRpId("id.test");
    p.setOrigins(Set.of("https://id.test:8443", "https://id.test"));
    p.validate();
    String fp = p.fingerprint();
    assertEquals(64, fp.length());
    p.setOrigins(new LinkedHashSet<>(List.of("https://id.test", "https://id.test:8443")));
    assertEquals(fp, p.fingerprint());
    p.setLoginRequiresUv(false);
    assertNotEquals(fp, p.fingerprint());
  }

  @Test
  void malformedOrUnsafeConfigurationIsRejectedBeforeActivation() {
    List<Consumer<PasskeyProperties>> variants =
        List.of(
            p -> p.setChallengeLifetimeSeconds(0),
            p -> p.setChallengeLifetimeSeconds(301),
            p -> p.setMaxCredentials(0),
            p -> p.setMaxCredentials(21),
            p -> p.setMinimumIntervalSeconds(0),
            p -> p.setMinimumIntervalSeconds(61),
            p -> p.setSsoLifetimeSeconds(-1),
            p -> p.setSsoLifetimeSeconds(3601),
            p -> p.setName(null),
            p -> p.setName(" "),
            p -> p.setName("x".repeat(65)),
            p -> {
              p.setEnabled(true);
              p.setRpId("id.test");
              p.setOrigins(Set.of("http://id.test"));
            });
    for (var change : variants) {
      var p = new PasskeyProperties();
      change.accept(p);
      assertThrows(IllegalArgumentException.class, p::validate);
    }
  }
}
