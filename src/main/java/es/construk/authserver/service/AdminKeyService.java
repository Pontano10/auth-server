package es.construk.authserver.service;

import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.jpa.repository.OperationalLockRepository;
import es.construk.authserver.security.KeyEncryptionService;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminKeyService {
  private final KeyRepository keyRepository;
  private final KeyEncryptionService keyEncryptionService;
  private final OperationalLockRepository operationalLocks;
  private final AuditLogService auditLogService;
  private final es.construk.authserver.jpa.repository.ClientRepository clients;

  /** Allowance for clock differences between the OP and the relying parties. */
  static final java.time.Duration CLOCK_SKEW = java.time.Duration.ofSeconds(60);

  @Transactional(readOnly = true)
  public List<Key> listKeys() {
    return keyRepository.findAll();
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public Key create(KeyCreateRequest req) {
    String alg = req.alg().trim().toUpperCase(Locale.ROOT);
    if (!Set.of("RS256", "RS384", "RS512", "ES256", "ES384", "ES512").contains(alg)) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Alg no soportado");
    }
    KeyPair pair = generatePair(alg);
    lockSigningKeys();
    String kid = UUID.randomUUID().toString();

    Key k = new Key();
    k.setKid(kid);
    k.setAlg(alg);
    k.setCreatedAt(Instant.now());
    k.setPublicPem(toPem("PUBLIC KEY", pair.getPublic().getEncoded()));
    k.setPrivatePem(
        keyEncryptionService.encrypt(toPem("PRIVATE KEY", pair.getPrivate().getEncoded())));

    boolean published = req.published();
    boolean activate = req.activate();
    if (activate) {
      published = true; // active implica published para no romper id_token
    }
    k.setPublished(published);
    k.setActive(false);
    keyRepository.save(k);
    auditLogService.record("CREATE_SIGNING_KEY", "KEY", kid, "GLOBAL", "alg=" + alg);

    if (activate) {
      setActive(kid);
      return keyRepository.findById(kid).orElseThrow();
    }
    return k;
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void setActive(String kid) {
    lockSigningKeys();
    Key target =
        keyRepository
            .findById(kid)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Key no encontrada"));

    if (!target.isPublished()) {
      target.setPublished(true);
    }

    if (!"RS256".equals(target.getAlg())
        && keyRepository.findByActiveTrue().stream().noneMatch(key -> "RS256".equals(key.getAlg()))) {
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "Debe mantenerse una clave RS256 activa para OIDC Core");
    }

    Instant now = Instant.now();
    for (Key k : keyRepository.findByActiveTrue()) {
      if (!k.getKid().equals(target.getKid()) && k.getAlg().equals(target.getAlg())) {
        k.setActive(false);
        k.setDeactivatedAt(now);
        keyRepository.save(k);
      }
    }
    target.setActive(true);
    target.setDeactivatedAt(null);
    keyRepository.save(target);
    auditLogService.record("ACTIVATE_SIGNING_KEY", "KEY", kid, "GLOBAL", null);
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void setPublished(String kid, boolean published) {
    lockSigningKeys();
    Key target =
        keyRepository
            .findById(kid)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Key no encontrada"));
    if (target.isActive() && !published) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "No se puede despublicar la clave activa");
    }
    Instant retirable = retirableAt(target);
    if (!published && retirable != null && Instant.now().isBefore(retirable)) {
      throw new ResponseStatusException(
          HttpStatus.CONFLICT,
          "Tokens signed by " + kid + " may still be valid until " + retirable);
    }
    target.setPublished(published);
    keyRepository.save(target);
    auditLogService.record("PUBLISH_SIGNING_KEY", "KEY", kid, "GLOBAL", "published=" + published);
  }

  /**
   * Encrypts plaintext PEMs and rewraps PEMs sealed with a previous key encryption key, under the
   * same mutex as key rotation. All or nothing: a key that cannot be opened aborts the transaction
   * and is named by kid, never by content.
   */
  @Transactional(isolation = Isolation.READ_COMMITTED)
  public int encryptExistingPrivateKeys() {
    lockSigningKeys();
    int count = 0;
    for (Key key : keyRepository.findAll()) {
      String stored = key.getPrivatePem();
      if (!keyEncryptionService.needsRewrap(stored)) continue;
      String pem;
      try {
        pem = stored.startsWith("enc:") ? keyEncryptionService.decrypt(stored) : stored;
      } catch (IllegalStateException ex) {
        throw new ResponseStatusException(
            HttpStatus.CONFLICT,
            "Signing key " + key.getKid() + " cannot be opened with the configured key encryption keys");
      }
      key.setPrivatePem(keyEncryptionService.encrypt(pem));
      keyRepository.save(key);
      count++;
    }
    auditLogService.record(
        "ENCRYPT_SIGNING_KEYS",
        "KEY",
        "existing",
        "GLOBAL",
        "count=" + count + " kek=" + keyEncryptionService.currentKeyId());
    return count;
  }

  /**
   * Earliest instant the public key can leave the JWKS: when it stopped signing plus the longest
   * token lifetime any client can get, plus clock skew. Null for a key that never signed.
   */
  public Instant retirableAt(Key key) {
    if (key.isActive()) return null;
    if (key.getDeactivatedAt() == null) return null;
    return key.getDeactivatedAt()
        .plusSeconds(clients.maxSignedTokenLifetimeSeconds())
        .plus(CLOCK_SKEW);
  }

  private static KeyPair generatePair(String alg) {
    try {
      if (alg.startsWith("RS")) {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
      }
      if (alg.equals("ES256")) {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
      }
      if (alg.equals("ES384")) {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp384r1"));
        return kpg.generateKeyPair();
      }
      if (alg.equals("ES512")) {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp521r1"));
        return kpg.generateKeyPair();
      }
    } catch (Exception e) {
      throw new ResponseStatusException(
          HttpStatus.INTERNAL_SERVER_ERROR, "No se pudo generar la clave", e);
    }
    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Alg no soportado: " + alg);
  }

  private void lockSigningKeys() {
    operationalLocks
        .acquire("signing_keys")
        .orElseThrow(
            () ->
                new IllegalStateException(
                    "Missing signing_keys database mutex; apply db/2026-10-07_security_audit.sql"));
  }

  private static String toPem(String type, byte[] der) {
    String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
    return "-----BEGIN " + type + "-----\n" + b64 + "\n-----END " + type + "-----\n";
  }
}
