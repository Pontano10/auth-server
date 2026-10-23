package es.construk.authserver.util;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.nimbusds.jose.crypto.*;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.security.KeyEncryptionService;
import es.construk.authserver.service.JwtService;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.junit.jupiter.api.Test;

class PemAndJwtContractsTest {
  static String pem(String type, byte[] bytes) {
    return "-----BEGIN "
        + type
        + "-----\n"
        + Base64.getMimeEncoder().encodeToString(bytes)
        + "\n-----END "
        + type
        + "-----";
  }

  @Test
  void allSupportedAlgorithmsProduceVerifiableTokensAndPublicOnlyJwks() throws Exception {
    var repo = mock(KeyRepository.class);
    var encryption = mock(KeyEncryptionService.class);
    when(encryption.decrypt(anyString())).thenAnswer(i -> i.getArgument(0));
    var jwt = new JwtService(repo, encryption);
    var rsa = KeyPairGenerator.getInstance("RSA");
    rsa.initialize(2048);
    KeyPair rsaPair = rsa.generateKeyPair();
    for (String alg : List.of("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")) {
      KeyPair pair = rsaPair;
      if (alg.startsWith("ES")) {
        var ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(
            new ECGenParameterSpec(
                switch (alg) {
                  case "ES256" -> "secp256r1";
                  case "ES384" -> "secp384r1";
                  default -> "secp521r1";
                }));
        pair = ec.generateKeyPair();
      }
      var key = new Key();
      key.setKid(alg);
      key.setAlg(alg);
      key.setActive(true);
      key.setPublished(true);
      key.setPrivatePem(pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
      key.setPublicPem(pem("PUBLIC KEY", pair.getPublic().getEncoded()));
      when(repo.findByActiveTrue()).thenReturn(List.of(key));
      when(repo.findByPublishedTrueOrderByCreatedAtDesc()).thenReturn(List.of(key));
      when(repo.findFirstByActiveTrueOrderByCreatedAtDesc()).thenReturn(Optional.of(key));
      SignedJWT signed =
          SignedJWT.parse(
              jwt.signIdToken(
                  "access-token", alg, b -> b.subject("user").issuer("https://auth.test")));
      assertTrue(
          alg.startsWith("RS")
              ? signed.verify(new RSASSAVerifier((RSAPublicKey) pair.getPublic()))
              : signed.verify(new ECDSAVerifier((ECPublicKey) pair.getPublic())));
      String digestAlg = "SHA-" + alg.substring(2);
      byte[] digest =
          MessageDigest.getInstance(digestAlg)
              .digest("access-token".getBytes(StandardCharsets.US_ASCII));
      assertEquals(
          PemUtils.b64url(Arrays.copyOf(digest, digest.length / 2)),
          signed.getJWTClaimsSet().getStringClaim("at_hash"));
      assertEquals("user", signed.getJWTClaimsSet().getSubject());
      @SuppressWarnings("unchecked")
      var jwks = (List<Map<String, Object>>) jwt.publicJwks().get("keys");
      assertEquals(1, jwks.size());
      assertEquals(alg, jwks.getFirst().get("alg"));
      assertFalse(jwks.getFirst().containsKey("d"));
      if (pair.getPrivate() instanceof ECPrivateKey ec) {
        String oid =
            switch (alg) {
              case "ES256" -> "1.2.840.10045.3.1.7";
              case "ES384" -> "1.3.132.0.34";
              default -> "1.3.132.0.35";
            };
        byte[] sec1 =
            new DERSequence(
                    new ASN1Encodable[] {
                      new ASN1Integer(1),
                      new DEROctetString(
                          PemUtils.leftPad(
                              ec.getS().toByteArray(),
                              PemUtils.ecCoordinateLengthBytes(ec.getParams()))),
                      new DERTaggedObject(true, 0, new ASN1ObjectIdentifier(oid)),
                      new DERTaggedObject(true, 1, new DERBitString(pair.getPublic().getEncoded()))
                    })
                .getEncoded();
        assertEquals(ec.getS(), PemUtils.readEcPrivateKey(pem("EC PRIVATE KEY", sec1)).getS());
      }
    }
    when(repo.findByActiveTrue()).thenReturn(List.of());
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken(b -> {}))
            .getCode());
    Key invalid = new Key();
    invalid.setAlg("HS256");
    invalid.setKid("bad");
    invalid.setPublished(true);
    invalid.setPrivatePem("bad");
    when(repo.findByActiveTrue()).thenReturn(List.of(invalid, invalid));
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken(b -> {}))
            .getCode());
    when(repo.findByActiveTrue()).thenReturn(List.of(invalid));
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken(b -> {}))
            .getCode());
    invalid.setPublished(false);
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken(b -> {}))
            .getCode());
    when(repo.findByPublishedTrueOrderByCreatedAtDesc()).thenReturn(List.of(invalid));
    assertThrows(IllegalStateException.class, jwt::publicJwks);
    invalid.setAlg("RS256");
    invalid.setPublished(true);
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken(b -> {}))
            .getCode());
    assertThrows(IllegalStateException.class, jwt::publicJwks);
  }

  @Test
  void clientSelectedIdTokenAlgorithmIsUsedWithoutFallback() throws Exception {
    var pairGenerator = KeyPairGenerator.getInstance("RSA");
    pairGenerator.initialize(2048);
    var pair = pairGenerator.generateKeyPair();
    String privatePem = pem("PRIVATE KEY", pair.getPrivate().getEncoded());
    var rs256 = new Key();
    rs256.setKid("rs256");
    rs256.setAlg("RS256");
    rs256.setActive(true);
    rs256.setPublished(true);
    rs256.setPrivatePem(privatePem);
    var rs384 = new Key();
    rs384.setKid("rs384");
    rs384.setAlg("RS384");
    rs384.setActive(true);
    rs384.setPublished(true);
    rs384.setPrivatePem(privatePem);
    var repo = mock(KeyRepository.class);
    when(repo.findByActiveTrue()).thenReturn(List.of(rs256, rs384));
    var encryption = mock(KeyEncryptionService.class);
    when(encryption.decrypt(anyString())).thenAnswer(invocation -> invocation.getArgument(0));
    var jwt = new JwtService(repo, encryption);
    assertEquals("RS256", jwt.getActiveAlg());
    assertNull(
        SignedJWT.parse(jwt.signIdToken(b -> b.subject("user")))
            .getJWTClaimsSet()
            .getClaim("at_hash"));

    SignedJWT token =
        SignedJWT.parse(jwt.signIdToken("access-token", "RS384", b -> b.subject("user")));
    assertEquals("RS384", token.getHeader().getAlgorithm().getName());
    assertTrue(token.verify(new RSASSAVerifier((RSAPublicKey) pair.getPublic())));
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken("access-token", "ES256", b -> b.subject("user")))
            .getCode());

    when(encryption.decrypt(privatePem)).thenThrow(new IllegalStateException("KEK unavailable"));
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken("access-token", "RS384", b -> b.subject("user")))
            .getCode());

    var ecGenerator = KeyPairGenerator.getInstance("EC");
    ecGenerator.initialize(new ECGenParameterSpec("secp384r1"));
    var wrongCurve = new Key();
    wrongCurve.setKid("wrong-curve");
    wrongCurve.setAlg("ES256");
    wrongCurve.setActive(true);
    wrongCurve.setPublished(true);
    wrongCurve.setPrivatePem(pem("PRIVATE KEY", ecGenerator.generateKeyPair().getPrivate().getEncoded()));
    when(repo.findByActiveTrue()).thenReturn(List.of(wrongCurve));
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> jwt.signIdToken("access-token", "ES256", b -> b.subject("user")))
            .getCode());
  }

  @Test
  void paddingAndInvalidEcContainersAreRejected() throws Exception {
    byte[] same = {1, 2};
    assertSame(same, PemUtils.leftPad(same, 2));
    assertArrayEquals(new byte[] {0, 1, 2}, PemUtils.leftPad(same, 3));
    assertArrayEquals(new byte[] {2}, PemUtils.leftPad(same, 1));
    assertThrows(IllegalArgumentException.class, () -> PemUtils.readEcPrivateKey(null));
    assertThrows(IllegalArgumentException.class, () -> PemUtils.readEcPrivateKey("unrecognized"));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            PemUtils.readEcPrivateKey(
                "-----BEGIN PRIVATE KEY-----missing-end")); // gitleaks:allow -- incomplete framing,
                                                            // no key material
    assertThrows(
        IllegalArgumentException.class,
        () ->
            PemUtils.readEcPrivateKey(
                "-----END PRIVATE KEY----- missing-begin")); // gitleaks:allow -- incomplete
                                                             // framing, no key material
    for (byte[] invalid :
        List.of(
            new byte[] {0x31, 0}, new byte[] {0x30, (byte) 0x80}, new byte[] {0x30, (byte) 0x85}))
      assertThrows(
          IllegalArgumentException.class,
          () -> PemUtils.readEcPrivateKey(pem("EC PRIVATE KEY", invalid)));
    byte[] unsupported =
        new DERSequence(
                new ASN1Encodable[] {
                  new ASN1Integer(1),
                  new DEROctetString(new byte[] {1}),
                  new DERTaggedObject(true, 0, new ASN1ObjectIdentifier("1.2.3"))
                })
            .getEncoded();
    assertThrows(
        java.security.spec.InvalidKeySpecException.class,
        () -> PemUtils.readEcPrivateKey(pem("EC PRIVATE KEY", unsupported)));
    byte[] noCurve =
        new DERSequence(
                new ASN1Encodable[] {new ASN1Integer(1), new DEROctetString(new byte[] {1})})
            .getEncoded();
    assertThrows(
        java.security.spec.InvalidKeySpecException.class,
        () -> PemUtils.readEcPrivateKey(pem("EC PRIVATE KEY", noCurve)));
    byte[] wrongCurve =
        new DERSequence(
                new ASN1Encodable[] {
                  new ASN1Integer(1),
                  new DEROctetString(new byte[] {1}),
                  new DERTaggedObject(true, 1, new ASN1Integer(1))
                })
            .getEncoded();
    assertThrows(
        java.security.spec.InvalidKeySpecException.class,
        () -> PemUtils.readEcPrivateKey(pem("EC PRIVATE KEY", wrongCurve)));
  }
}
