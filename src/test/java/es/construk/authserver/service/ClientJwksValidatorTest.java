package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ClientJwksValidatorTest {
  private final ClientJwksValidator validator = new ClientJwksValidator();

  @Test
  void acceptsAndNormalizesPublicRsaKeysForRotation() throws Exception {
    var first = new RSAKeyGenerator(2048).keyID("old-key").generate();
    var next = new RSAKeyGenerator(2048).keyID("new-key").generate();
    String normalized =
        validator.validateAndNormalize(
            new JWKSet(List.of(first.toPublicJWK(), next.toPublicJWK())).toString(), "RS256");

    JWKSet result = JWKSet.parse(normalized);
    assertEquals(List.of("old-key", "new-key"), result.getKeys().stream().map(k -> k.getKeyID()).toList());
    assertTrue(result.getKeys().stream().noneMatch(k -> k.isPrivate()));
    assertFalse(
        JWKSet.parse(validator.validateAndNormalize(new JWKSet(first.toPublicJWK()).toString(), "PS256"))
            .getKeys()
            .getFirst()
            .isPrivate());
  }

  @Test
  void acceptsConsistentPublicSigningMetadata() throws Exception {
    var generated = new RSAKeyGenerator(2048).keyID("metadata-key").generate();
    RSAKey signingKey =
        new RSAKey.Builder(generated)
            .keyUse(KeyUse.SIGNATURE)
            .keyOperations(Set.of(KeyOperation.VERIFY))
            .algorithm(JWSAlgorithm.RS256)
            .build();

    String normalized =
        validator.validateAndNormalize(new JWKSet(signingKey.toPublicJWK()).toString(), "RS256");

    var result = JWKSet.parse(normalized).getKeys().getFirst();
    assertEquals("metadata-key", result.getKeyID());
    assertEquals(KeyUse.SIGNATURE, result.getKeyUse());
    assertTrue(result.getKeyOperations().contains(KeyOperation.VERIFY));
    assertEquals(JWSAlgorithm.RS256, result.getAlgorithm());
  }

  @Test
  void acceptsP256OnlyForEs256() throws Exception {
    var key = new ECKeyGenerator(Curve.P_256).keyID("ec-key").generate();
    assertEquals(
        "ec-key",
        JWKSet.parse(validator.validateAndNormalize(
                new JWKSet(key.toPublicJWK()).toString(), "ES256"))
            .getKeys()
            .getFirst()
            .getKeyID());
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(new JWKSet(key.toPublicJWK()).toString(), "RS256"));
  }

  @Test
  void rejectsPrivateMaterialDuplicateIdsUnsupportedKeysAndOversizedSets() throws Exception {
    var first = new RSAKeyGenerator(2048).keyID("same").generate();
    var duplicate = new RSAKeyGenerator(2048).keyID("same").generate();
    String privateJwks =
        "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"same\",\"n\":\""
            + first.getModulus()
            + "\",\"e\":\""
            + first.getPublicExponent()
            + "\",\"d\":\""
            + first.getPrivateExponent()
            + "\"}]}";
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(privateJwks, "RS256"));
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(
            new JWKSet(List.of(first.toPublicJWK(), duplicate.toPublicJWK())).toString(), "RS256"));
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(new JWKSet(first.toPublicJWK()).toString(), "HS256"));
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize("x".repeat(ClientJwksValidator.MAX_JWKS_LENGTH + 1), "RS256"));
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize("not-json", "RS256"));
  }

  @Test
  void rejectsKeysThatCannotVerifySignatures() throws Exception {
    var encryptOnly =
        new RSAKeyGenerator(2048)
            .keyID("encrypt-only")
            .keyOperations(Set.of(KeyOperation.ENCRYPT))
            .generate();
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(new JWKSet(encryptOnly.toPublicJWK()).toString(), "RS256"));
    assertFalse(ClientJwksValidator.supportedAlgorithm(JWSAlgorithm.HS256.getName()));
  }

  @Test
  void rejectsMissingOrUnboundedJwkSetsAndKeyIdentifiers() throws Exception {
    assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize(null, "RS256"));
    assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize(" ", "RS256"));
    assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("{}", "RS256"));
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize("{\"keys\":\"not-an-array\"}", "RS256"));

    var key = new RSAKeyGenerator(2048).keyID("rotation-key").generate().toPublicJWK();
    List<com.nimbusds.jose.jwk.JWK> tooMany = new ArrayList<>();
    for (int index = 0; index <= ClientJwksValidator.MAX_KEYS; index++) tooMany.add(key);
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(new JWKSet(tooMany).toString(), "RS256"));

    var withoutId = new RSAKeyGenerator(2048).generate().toPublicJWK();
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(new JWKSet(withoutId).toString(), "RS256"));
    String blankId = new JWKSet(key).toString().replace("rotation-key", "");
    assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize(blankId, "RS256"));
    String longId = new JWKSet(key).toString().replace("rotation-key", "k".repeat(129));
    assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize(longId, "RS256"));
  }

  @Test
  void rejectsMismatchedUseAlgorithmAndWeakRsaKeys() throws Exception {
    var key = new RSAKeyGenerator(2048).keyID("metadata-key").generate();
    String base = new JWKSet(key.toPublicJWK()).toString();
    String encryptionKey =
        base.replace("\"kid\":\"metadata-key\"", "\"kid\":\"metadata-key\",\"use\":\"enc\"");
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(encryptionKey, "RS256"));
    String wrongAlgorithm =
        base.replace("\"kid\":\"metadata-key\"", "\"kid\":\"metadata-key\",\"alg\":\"PS256\"");
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(wrongAlgorithm, "RS256"));

    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(1024);
    RSAPublicKey weakPublicKey = (RSAPublicKey) generator.generateKeyPair().getPublic();
    RSAKey weakKey = new RSAKey.Builder(weakPublicKey).keyID("weak").build();
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(new JWKSet(weakKey).toString(), "RS256"));
  }

  @Test
  void rejectsNonSigningCurvesAndMalformedKeyEntries() throws Exception {
    var p384 = new ECKeyGenerator(Curve.P_384).keyID("p384").generate().toPublicJWK();
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize(new JWKSet(p384).toString(), "ES256"));
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize("{\"keys\":[null]}", "RS256"));
    assertThrows(
        IllegalArgumentException.class,
        () -> validator.validateAndNormalize("{\"keys\":[42]}", "RS256"));
    assertFalse(ClientJwksValidator.supportedAlgorithm(null));

    var encryptionOnly =
        new RSAKeyGenerator(2048)
            .keyID("verify-only")
            .keyOperations(Set.of(KeyOperation.ENCRYPT))
            .generate();
    assertFalse(ClientJwksValidator.compatible(encryptionOnly.toPublicJWK(), "ES256"));
    assertFalse(ClientJwksValidator.compatible(p384, "RS256"));
  }
}
