package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.security.KeyEncryptionService;
import java.util.List;
import org.junit.jupiter.api.Test;

class IdTokenSigningAlgorithmsTest {
  private static Key key(String algorithm, boolean published, String privatePem) {
    var key = new Key();
    key.setAlg(algorithm);
    key.setActive(true);
    key.setPublished(published);
    key.setPrivatePem(privatePem);
    return key;
  }

  private static String privatePem(String algorithm) throws Exception {
    String curve =
        switch (algorithm) {
          case "ES256" -> "secp256r1";
          case "ES384" -> "secp384r1";
          default -> "secp521r1";
        };
    return privatePem(algorithm, curve, 2048);
  }

  private static String privatePem(String algorithm, String curve, int rsaBits) throws Exception {
    var generator = java.security.KeyPairGenerator.getInstance(algorithm.startsWith("RS") ? "RSA" : "EC");
    if (algorithm.startsWith("RS")) generator.initialize(rsaBits);
    else generator.initialize(new java.security.spec.ECGenParameterSpec(curve));
    byte[] encoded = generator.generateKeyPair().getPrivate().getEncoded();
    return "-----BEGIN " + "PRIVATE KEY-----\n"
        + java.util.Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(encoded)
        + "\n-----END " + "PRIVATE KEY-----";
  }

  @Test
  void advertisesOnlyUniqueActivePublishedAndDecryptableAlgorithms() {
    var keys = mock(KeyRepository.class);
    var encryption = mock(KeyEncryptionService.class);
    String rsa = assertDoesNotThrow(() -> privatePem("RS256"));
    String ec = assertDoesNotThrow(() -> privatePem("ES256"));
    when(encryption.decrypt(anyString())).thenAnswer(invocation -> invocation.getArgument(0));
    when(keys.findByActiveTrue())
        .thenReturn(
            List.of(
                key("RS256", true, rsa),
                key("ES256", true, ec),
                key("ES384", false, "unpublished")));
    var registry = new IdTokenSigningAlgorithms(keys, encryption);

    assertEquals(List.of("RS256", "ES256"), registry.available());
    assertTrue(registry.available("es256"));
    assertFalse(registry.available("ES384"));
    assertEquals("RS256", registry.normalize(null));
    assertEquals("RS256", registry.normalize(" "));
    assertEquals("ES256", registry.normalize(" es256 "));
    assertThrows(IllegalArgumentException.class, () -> registry.normalize("HS256"));
  }

  @Test
  void everySupportedRsaAndEcCurveIsAdvertisedWhenItsKeyIsUsable() throws Exception {
    var keys = mock(KeyRepository.class);
    var encryption = mock(KeyEncryptionService.class);
    String rsa = privatePem("RS256");
    String p256 = privatePem("ES256");
    String p384 = privatePem("ES384");
    String p521 = privatePem("ES512");
    when(encryption.decrypt(anyString())).thenAnswer(invocation -> invocation.getArgument(0));
    when(keys.findByActiveTrue())
        .thenReturn(
            List.of(
                key("RS256", true, rsa),
                key("RS384", true, rsa),
                key("RS512", true, rsa),
                key("ES256", true, p256),
                key("ES384", true, p384),
                key("ES512", true, p521)));

    assertEquals(IdTokenSigningAlgorithms.SUPPORTED, new IdTokenSigningAlgorithms(keys, encryption).available());
  }

  @Test
  void duplicateActiveKeysAndMissingEncryptionKeyAreUnavailable() {
    var keys = mock(KeyRepository.class);
    var encryption = mock(KeyEncryptionService.class);
    String rsa = assertDoesNotThrow(() -> privatePem("RS256"));
    when(encryption.decrypt(rsa)).thenReturn(rsa);
    when(encryption.decrypt("bad")).thenThrow(new IllegalStateException("cannot decrypt"));
    when(keys.findByActiveTrue())
        .thenReturn(List.of(key("RS256", true, rsa), key("RS256", true, rsa)));
    var registry = new IdTokenSigningAlgorithms(keys, encryption);
    assertFalse(registry.available("RS256"));

    when(keys.findByActiveTrue()).thenReturn(List.of(key("ES256", true, "bad")));
    assertFalse(registry.available("ES256"));
  }

  @Test
  void rejectsUnpublishedUnsupportedMismatchedAndUndersizedKeyMaterial() throws Exception {
    var encryption = mock(KeyEncryptionService.class);
    when(encryption.decrypt(anyString())).thenAnswer(invocation -> invocation.getArgument(0));
    String rsa = privatePem("RS256");
    String smallRsa = privatePem("RS256", "", 1024);
    String p384 = privatePem("ES384");

    assertFalse(IdTokenSigningAlgorithms.isUsable(key("RS256", false, rsa), encryption));
    assertFalse(IdTokenSigningAlgorithms.isUsable(key("PS256", true, rsa), encryption));
    assertFalse(IdTokenSigningAlgorithms.isUsable(key("RS256", true, smallRsa), encryption));
    assertFalse(IdTokenSigningAlgorithms.isUsable(key("ES256", true, p384), encryption));
    assertFalse(IdTokenSigningAlgorithms.isUsable(key("ES256", true, rsa), encryption));
    assertTrue(IdTokenSigningAlgorithms.isUsable(key("ES384", true, p384), encryption));
  }
}
