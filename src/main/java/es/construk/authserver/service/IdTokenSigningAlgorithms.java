package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.security.KeyEncryptionService;
import es.construk.authserver.util.PemUtils;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import org.springframework.stereotype.Service;

/** Registry of algorithms this OP can currently use for client ID tokens. */
@Service
public class IdTokenSigningAlgorithms {
  public static final List<String> SUPPORTED =
      List.of("RS256", "RS384", "RS512", "ES256", "ES384", "ES512");
  private static final Set<String> SUPPORTED_SET = Set.copyOf(SUPPORTED);

  private final KeyRepository keys;
  private final KeyEncryptionService encryption;

  public IdTokenSigningAlgorithms(KeyRepository keys, KeyEncryptionService encryption) {
    this.keys = keys;
    this.encryption = encryption;
  }

  public String normalize(String value) {
    String normalized = value == null || value.isBlank() ? "RS256" : value.trim().toUpperCase(Locale.ROOT);
    if (!SUPPORTED_SET.contains(normalized)) throw new IllegalArgumentException("Unsupported ID token signing algorithm");
    return normalized;
  }

  /** Only active, published and decryptable keys are usable for new ID tokens. */
  public List<String> available() {
    var active = keys.findByActiveTrue();
    return SUPPORTED.stream().filter(alg -> available(alg, active)).toList();
  }

  public boolean available(String algorithm) {
    String normalized = normalize(algorithm);
    return available(normalized, keys.findByActiveTrue());
  }

  private boolean available(String algorithm, List<Key> active) {
    List<Key> matching = active.stream().filter(key -> algorithm.equals(key.getAlg())).toList();
    return matching.size() == 1 && isUsable(matching.getFirst(), encryption);
  }

  /** Checks that an active key is published, decryptable and compatible with its JOSE algorithm. */
  public static boolean isUsable(Key key, KeyEncryptionService encryption) {
    if (key == null) return false;
    if (!key.isPublished() || !SUPPORTED_SET.contains(key.getAlg())) return false;
    try {
      return isUsable(key, encryption.decrypt(key.getPrivatePem()));
    } catch (Exception exception) {
      return false;
    }
  }

  /** Checks already-decrypted private material at the signing boundary. */
  static boolean isUsable(Key key, String privatePem) {
    if (key == null
        || privatePem == null
        || !key.isPublished()
        || !SUPPORTED_SET.contains(key.getAlg())) return false;
    try {
      if (key.getAlg().startsWith("RS")) {
        return PemUtils.readRsaPrivateKey(privatePem).getModulus().bitLength() >= 2048;
      }
      ECPrivateKey privateKey = PemUtils.readEcPrivateKey(privatePem);
      int coordinateLength = PemUtils.ecCoordinateLengthBytes(privateKey.getParams());
      return switch (key.getAlg()) {
        case "ES256" -> coordinateLength == 32;
        case "ES384" -> coordinateLength == 48;
        case "ES512" -> coordinateLength == 66;
        default -> false;
      };
    } catch (Exception exception) {
      return false;
    }
  }
}
