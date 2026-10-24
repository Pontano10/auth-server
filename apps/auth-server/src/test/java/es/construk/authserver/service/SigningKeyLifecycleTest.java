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
  ClientRepository clients = mock(ClientRepository.class);
  AdminKeyService service =
      new AdminKeyService(keys, encryption, locks, mock(AuditLogService.class), clients);
  Map<String, Key> stored = new HashMap<>();

  void fixture() {
    when(locks.acquire("signing_keys"))
        .thenReturn(Optional.of(new OperationalLock("signing_keys")));
    when(encryption.encrypt(anyString())).thenAnswer(i -> "enc:v1:" + i.getArgument(0));
    when(encryption.needsRewrap(anyString()))
        .thenAnswer(i -> !i.<String>getArgument(0).startsWith("enc:"));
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
  void generatedKeysAreEncryptedAndActivationKeepsOnePublishedKeyPerAlgorithm() throws Exception {
    fixture();
    service.create(new KeyCreateRequest("RS256", true, true));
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
      assertEquals(
          1,
          service.listKeys().stream()
              .filter(Key::isActive)
              .filter(active -> alg.equals(active.getAlg()))
              .count());
      assertTrue(
          service.listKeys().stream()
              .anyMatch(active -> active.isActive() && "RS256".equals(active.getAlg())));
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

  /** OPS-03: a replaced key stays in the JWKS until every token it may have signed expired. */
  @Test
  void aReplacedKeyCannotLeaveTheJwksWhileItsTokensMayBeValid() {
    fixture();
    when(clients.maxSignedTokenLifetimeSeconds()).thenReturn(900L);
    service.create(new KeyCreateRequest("RS256", true, true));
    Key old = service.create(new KeyCreateRequest("ES256", true, false));
    Key fresh = service.create(new KeyCreateRequest("ES256", false, true));
    assertNull(service.retirableAt(old), "the active key is never retirable");
    assertNull(service.retirableAt(fresh), "a key that never signed can go at once");

    var before = java.time.Instant.now();
    service.setActive(fresh.getKid());
    assertNotNull(old.getDeactivatedAt());
    assertFalse(old.getDeactivatedAt().isBefore(before));
    assertNull(fresh.getDeactivatedAt());
    var retirable = service.retirableAt(old);
    assertEquals(old.getDeactivatedAt().plusSeconds(960), retirable, "900 s lifetime + 60 s skew");

    var refused =
        assertThrows(
            org.springframework.web.server.ResponseStatusException.class,
            () -> service.setPublished(old.getKid(), false));
    assertEquals(409, refused.getStatusCode().value());
    assertTrue(old.isPublished());

    old.setDeactivatedAt(java.time.Instant.now().minusSeconds(961));
    service.setPublished(old.getKid(), false);
    assertFalse(old.isPublished());

    service.setActive(old.getKid());
    assertNull(old.getDeactivatedAt(), "reactivation restarts the window on the next switch");
    assertNotNull(fresh.getDeactivatedAt());
  }
}
