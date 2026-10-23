package es.construk.authserver.security.webauthn;

import static org.junit.jupiter.api.Assertions.*;

import java.util.*;
import org.junit.jupiter.api.Test;

class WebAuthnPolicyTest {
  @Test
  void originsAreExactImmutableAndBoundToTheRpHostRatherThanTheContext() {
    var origins = new HashSet<>(Set.of("https://id.example.test:8443"));
    var p = new WebAuthnPolicy("id.example.test", origins, true);
    origins.clear();
    assertEquals(1, p.origins().size());
    assertEquals(1, p.trustedOrigins().size());
    assertThrows(UnsupportedOperationException.class, () -> p.origins().clear());
    assertTrue(p.requiresUv(WebAuthnPolicy.Purpose.AUTHENTICATION));
    assertTrue(
        new WebAuthnPolicy("id.example.test", Set.of("https://id.example.test"), false)
            .requiresUv(WebAuthnPolicy.Purpose.PRIVILEGED_ACTION));
    assertThrows(IllegalArgumentException.class, () -> p.requiresUv(null));
  }

  @Test
  void malformedRpIdsFailClosed() {
    for (String rp :
        Arrays.asList(
            null,
            "",
            "EXAMPLE.test",
            "https://id.test",
            "id.test/ctx",
            "id.test:443",
            "*.test",
            "127.0.0.1",
            "a..test",
            ".id.test",
            "id.test.",
            "-a.test",
            "a-.test",
            "a".repeat(64) + ".test",
            "a".repeat(254)))
      assertThrows(
          IllegalArgumentException.class,
          () -> new WebAuthnPolicy(rp, Set.of("https://id.test"), true));
  }

  @Test
  void malformedOrImplicitOriginsCannotRelaxTheTrustBoundary() {
    for (Set<String> origins :
        Arrays.asList(
            null,
            Set.<String>of(),
            Set.of("https://id.test/a"),
            Set.of("http://id.test"),
            Set.of("https://other.test"),
            Set.of("https://sub.id.test"),
            Set.of("https://u@id.test"),
            Set.of("https://id.test?q=1"),
            Set.of("https://id.test#x"),
            Set.of("https://id.test:0"),
            Set.of("https://id.test:65536"),
            Set.of("bad uri")))
      assertThrows(
          IllegalArgumentException.class, () -> new WebAuthnPolicy("id.test", origins, true));
    var many = new HashSet<String>();
    for (int i = 1; i <= 9; i++) many.add("https://id.test:" + i);
    assertThrows(IllegalArgumentException.class, () -> new WebAuthnPolicy("id.test", many, true));
    var nullable = new HashSet<String>();
    nullable.add(null);
    assertThrows(
        IllegalArgumentException.class, () -> new WebAuthnPolicy("id.test", nullable, true));
  }
}
