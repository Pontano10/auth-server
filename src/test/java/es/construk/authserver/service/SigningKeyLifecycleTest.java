package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.KeyEncryptionService;
import es.construk.authserver.util.PemUtils;
import java.util.*;
import org.junit.jupiter.api.Test;

class SigningKeyLifecycleTest {
  KeyRepository keys = mock(KeyRepository.class);
  OperationalLockRepository locks = mock(OperationalLockRepository.class);
  KeyEncryptionService encryption = mock(KeyEncryptionService.class);
  AdminKeyService service =
      new AdminKeyService(keys, encryption, locks, mock(AuditLogService.class));
  Map<String, Key> stored = new HashMap<>();

  void fixture() {
    when(locks.acquire("signing_keys"))
        .thenReturn(Optional.of(new OperationalLock("signing_keys")));
    when(encryption.encrypt(anyString())).thenAnswer(i -> "enc:v1:" + i.getArgument(0));
    when(keys.save(any()))
        .thenAnswer(
            i -> {
              Key key = i.getArgument(0);
              stored.put(key.getKid(), key);
              return key;
            });
    when(keys.findById(anyString()))
        .thenAnswer(i -> Optional.ofNullable(stored.get(i.getArgument(0))));
    when(keys.findAll()).thenAnswer(i -> List.copyOf(stored.values()));
    when(keys.findByActiveTrue())
        .thenAnswer(i -> stored.values().stream().filter(Key::isActive).toList());
  }

  @Test
  void generatedKeysAreEncryptedAndActivationKeepsExactlyOnePublishedKey() throws Exception {
    fixture();
    for (String alg : List.of("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")) {
      Key key = service.create(new KeyCreateRequest(" " + alg.toLowerCase() + " ", false, false));
      assertEquals(alg, key.getAlg());
      assertTrue(key.getPrivatePem().startsWith("enc:v1:"));
      assertNotNull(
          alg.startsWith("RS")
              ? PemUtils.readRsaPublicKey(key.getPublicPem())
              : PemUtils.readEcPublicKey(key.getPublicPem()));
      assertFalse(key.isPublished());
      service.setPublished(key.getKid(), true);
      assertTrue(key.isPublished());
      service.setPublished(key.getKid(), false);
      service.setActive(key.getKid());
      assertTrue(key.isActive());
      assertTrue(key.isPublished());
      assertEquals(1, service.listKeys().stream().filter(Key::isActive).count());
      assertEquals(
          400,
          assertThrows(
                  org.springframework.web.server.ResponseStatusException.class,
                  () -> service.setPublished(key.getKid(), false))
              .getStatusCode()
              .value());
      service.setPublished(key.getKid(), true);
      service.setActive(key.getKid());
    }
    Key activated = service.create(new KeyCreateRequest("RS256", true, false));
    assertTrue(activated.isActive());
    assertTrue(activated.isPublished());
  }

  @Test
  void migrationSkipsEncryptedKeysAndMissingMutexFailsClosed() {
    fixture();
    Key plaintext = new Key();
    plaintext.setKid("plain");
    plaintext.setPrivatePem("PEM");
    stored.put("plain", plaintext);
    Key encrypted = new Key();
    encrypted.setKid("encrypted");
    encrypted.setPrivatePem("enc:v1:already");
    stored.put("encrypted", encrypted);
    assertEquals(1, service.encryptExistingPrivateKeys());
    assertEquals(0, service.encryptExistingPrivateKeys());
    assertEquals("enc:v1:PEM", plaintext.getPrivatePem());
    assertEquals("enc:v1:already", encrypted.getPrivatePem());
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.create(new KeyCreateRequest("HS256", false, false)));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.setActive("absent"));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.setPublished("absent", true));
    when(locks.acquire("signing_keys")).thenReturn(Optional.empty());
    assertThrows(IllegalStateException.class, service::encryptExistingPrivateKeys);
  }
}
