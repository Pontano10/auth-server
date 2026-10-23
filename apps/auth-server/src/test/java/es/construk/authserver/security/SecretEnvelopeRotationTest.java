package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Base64;
import org.junit.jupiter.api.Test;

/** OPS-03: key encryption key versioning, rewrap and failure modes. */
class SecretEnvelopeRotationTest {
  static String key(int seed) {
    byte[] bytes = new byte[32];
    bytes[0] = (byte) seed;
    return Base64.getEncoder().encodeToString(bytes);
  }

  @Test
  void newValuesNameTheCurrentKeyAndOldOnesStayReadableUntilRewrapped() {
    var before = new SecretEnvelope(key(1));
    String legacy = before.seal("secret", "ctx");
    assertTrue(legacy.startsWith("enc:v2:v1:"));
    String preVersioning = "enc:v1:" + legacy.substring("enc:v2:v1:".length());

    var rotated = new SecretEnvelope(key(2), "k2026", "v1:" + key(1));
    assertEquals("k2026", rotated.currentKeyId());
    assertEquals("secret", rotated.open(legacy, "ctx"));
    assertEquals("secret", rotated.open(preVersioning, "ctx"), "pre-versioning values belong to v1");
    assertTrue(rotated.needsRewrap(legacy));
    assertTrue(rotated.needsRewrap(preVersioning));
    assertTrue(rotated.needsRewrap("plaintext"));

    String rewrapped = rotated.seal(rotated.open(legacy, "ctx"), "ctx");
    assertTrue(rewrapped.startsWith("enc:v2:k2026:"));
    assertFalse(rotated.needsRewrap(rewrapped));

    var retired = new SecretEnvelope(key(2), "k2026", "");
    assertEquals("secret", retired.open(rewrapped, "ctx"));
    var missing = assertThrows(IllegalStateException.class, () -> retired.open(legacy, "ctx"));
    assertTrue(missing.getMessage().contains("v1"), "the missing key is named, not the content");
    assertFalse(missing.getMessage().contains("secret"));
  }

  @Test
  void aWrongKeyUnderTheRightIdIsRejected() {
    String value = new SecretEnvelope(key(1)).seal("secret", "ctx");
    var impostor = new SecretEnvelope(key(3), "v1", "");
    assertThrows(IllegalStateException.class, () -> impostor.open(value, "ctx"));
    assertThrows(IllegalStateException.class, () -> impostor.open("enc:v2:v1", "ctx"));
  }

  @Test
  void invalidKeyringConfigurationFailsAtStartup() {
    assertThrows(IllegalArgumentException.class, () -> new SecretEnvelope(key(1), "bad id", ""));
    assertThrows(IllegalArgumentException.class, () -> new SecretEnvelope(key(1), "a", "noseparator"));
    assertThrows(IllegalArgumentException.class, () -> new SecretEnvelope(key(1), "a", "a:" + key(2)));
    assertThrows(IllegalArgumentException.class, () -> new SecretEnvelope(key(1), "a", "b:short"));
    assertThrows(IllegalArgumentException.class, () -> new SecretEnvelope(null, "a", ""));
  }
}
