package es.construk.authserver.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Component;

/** Validates and stores only locally registered public signing keys for client authentication. */
@Component
public class ClientJwksValidator {
  public static final int MAX_JWKS_LENGTH = 16_384;
  public static final int MAX_KEYS = 10;
  private static final Set<String> PRIVATE_JWK_MEMBERS =
      Set.of("d", "p", "q", "dp", "dq", "qi", "oth", "k");

  public String validateAndNormalize(String value, String signingAlgorithm) {
    if (value == null || value.isBlank() || value.length() > MAX_JWKS_LENGTH)
      throw new IllegalArgumentException("A bounded public JWK Set is required");
    if (!supportedAlgorithm(signingAlgorithm))
      throw new IllegalArgumentException("Unsupported client assertion signing algorithm");

    final Map<String, Object> raw;
    try {
      raw = JSONObjectUtils.parse(value);
    } catch (ParseException | RuntimeException ex) {
      throw new IllegalArgumentException("Invalid public JWK Set", ex);
    }
    rejectPrivateMaterial(raw);

    final JWKSet parsed;
    try {
      parsed = JWKSet.parse(raw);
    } catch (ParseException | RuntimeException ex) {
      throw new IllegalArgumentException("Invalid public JWK Set", ex);
    }
    if (parsed.getKeys().isEmpty() || parsed.getKeys().size() > MAX_KEYS)
      throw new IllegalArgumentException("The public JWK Set must contain between 1 and 10 keys");

    Set<String> keyIds = new HashSet<>();
    List<JWK> publicKeys = new ArrayList<>();
    for (JWK key : parsed.getKeys()) {
      String keyId = key.getKeyID();
      if (keyId == null || keyId.isBlank() || keyId.length() > 128 || !keyIds.add(keyId))
        throw new IllegalArgumentException("Every public key needs a unique, bounded kid");
      if (key.isPrivate()) throw new IllegalArgumentException("Private key material is not accepted");
      if (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse()))
        throw new IllegalArgumentException("Client keys must be signing keys");
      Set<KeyOperation> operations = key.getKeyOperations();
      if (operations != null && !operations.isEmpty() && !operations.contains(KeyOperation.VERIFY))
        throw new IllegalArgumentException("Client keys must permit signature verification");
      if (key.getAlgorithm() != null && !signingAlgorithm.equals(key.getAlgorithm().getName()))
        throw new IllegalArgumentException("The key algorithm must match the registered algorithm");
      if (!compatible(key, signingAlgorithm))
        throw new IllegalArgumentException("The public key is incompatible with the registered algorithm");
      publicKeys.add(key.toPublicJWK());
    }
    return new JWKSet(publicKeys).toString();
  }

  public static boolean supportedAlgorithm(String value) {
    return JWSAlgorithm.RS256.getName().equals(value)
        || JWSAlgorithm.PS256.getName().equals(value)
        || JWSAlgorithm.ES256.getName().equals(value);
  }

  public static boolean compatible(JWK key, String algorithm) {
    if (key instanceof RSAKey rsa) {
      return (JWSAlgorithm.RS256.getName().equals(algorithm)
              || JWSAlgorithm.PS256.getName().equals(algorithm))
          && rsa.getModulus() != null
          && rsa.getModulus().decodeToBigInteger().bitLength() >= 2048;
    }
    if (key instanceof ECKey ec) {
      return JWSAlgorithm.ES256.getName().equals(algorithm) && Curve.P_256.equals(ec.getCurve());
    }
    return false;
  }

  private static void rejectPrivateMaterial(Map<String, Object> jwks) {
    Object rawKeys = jwks.get("keys");
    if (!(rawKeys instanceof List<?> keys)) return;
    for (Object candidate : keys) {
      if (!(candidate instanceof Map<?, ?> key)) continue;
      if (PRIVATE_JWK_MEMBERS.stream().anyMatch(key::containsKey))
        throw new IllegalArgumentException("Private key material is not accepted");
    }
  }
}
