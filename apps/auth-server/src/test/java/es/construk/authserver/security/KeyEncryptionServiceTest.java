package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Base64;
import org.junit.jupiter.api.Test;

class KeyEncryptionServiceTest {
  private final KeyEncryptionService service =
      new KeyEncryptionService(Base64.getEncoder().encodeToString(new byte[32]));

  @Test
  void encryptedKeyRoundTripsWithARandomNonce() {
    String a = service.encrypt("private PEM"), b = service.encrypt("private PEM");
    assertNotEquals(a, b);
    assertFalse(a.contains("private PEM"));
    assertEquals("private PEM", service.decrypt(a));
    assertThrows(IllegalStateException.class, () -> service.decrypt("private PEM"));
    assertThrows(IllegalStateException.class, () -> service.decrypt(null));
  }

  @Test
  void modifiedCiphertextIsRejected() {
    String value = service.encrypt("private PEM");
    byte[] bytes = Base64.getDecoder().decode(value.substring(10));
    bytes[15] ^= 1;
    assertThrows(
        IllegalStateException.class,
        () -> service.decrypt("enc:v2:v1:" + Base64.getEncoder().encodeToString(bytes)));
  }

  @Test
  void invalidEncryptionKeyIsRejected() {
    assertThrows(IllegalArgumentException.class, () -> new KeyEncryptionService("short"));
  }
}
