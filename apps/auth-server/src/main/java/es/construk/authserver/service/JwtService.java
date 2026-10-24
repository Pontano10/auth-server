package es.construk.authserver.service;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.security.KeyEncryptionService;
import es.construk.authserver.util.PemUtils;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Consumer;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class JwtService {
  private final KeyRepository keyRepo;
  private final KeyEncryptionService keyEncryptionService;

  @Getter
  @Value("${oidc.issuer}")
  private String issuer;

  public String signIdToken(Consumer<JWTClaimsSet.Builder> claimsCustomizer) {
    return signIdToken(null, claimsCustomizer);
  }

  public String signIdToken(String accessToken, Consumer<JWTClaimsSet.Builder> claimsCustomizer) {
    return sign(accessToken, JOSEObjectType.JWT, null, claimsCustomizer);
  }

  public String signIdToken(
      String accessToken,
      String algorithm,
      Consumer<JWTClaimsSet.Builder> claimsCustomizer) {
    return sign(accessToken, JOSEObjectType.JWT, algorithm, claimsCustomizer);
  }

  public String signAccessToken(Consumer<JWTClaimsSet.Builder> claimsCustomizer) {
    return sign(null, new JOSEObjectType("at+jwt"), null, claimsCustomizer);
  }

  public String signLogoutToken(Consumer<JWTClaimsSet.Builder> claimsCustomizer) {
    return sign(null, new JOSEObjectType("logout+jwt"), null, claimsCustomizer);
  }

  private String sign(
      String accessToken,
      JOSEObjectType type,
      String requestedAlgorithm,
      Consumer<JWTClaimsSet.Builder> claimsCustomizer) {
    List<Key> activeKeys = keyRepo.findByActiveTrue();
    Key active;
    if (requestedAlgorithm != null) {
      List<Key> matching =
          activeKeys.stream()
              .filter(key -> requestedAlgorithm.equals(key.getAlg()))
              .toList();
      if (matching.size() != 1) throw signingKeyUnavailable();
      active = matching.getFirst();
    } else {
      List<Key> defaults =
          activeKeys.stream().filter(key -> "RS256".equals(key.getAlg())).toList();
      if (defaults.size() != 1)
        throw signingKeyUnavailable();
      active = defaults.getFirst();
    }

    JWSAlgorithm alg = JWSAlgorithm.parse(active.getAlg());
    String privatePem;
    JWSSigner signer;
    try {
      privatePem = keyEncryptionService.decrypt(active.getPrivatePem());
      if (!IdTokenSigningAlgorithms.isUsable(active, privatePem)) throw signingKeyUnavailable();
      signer = jwsSigner(privatePem, alg);
    } catch (RuntimeException exception) {
      throw signingKeyUnavailable();
    }

    JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
    claimsCustomizer.accept(builder);
    if (accessToken != null) {
      String hashAlgorithm =
          switch (alg.getName()) {
            case "RS256", "ES256" -> "SHA-256";
            case "RS384", "ES384" -> "SHA-384";
            case "RS512", "ES512" -> "SHA-512";
            default -> throw new IllegalStateException("Unsupported ID token algorithm");
          };
      try {
        byte[] digest =
            java.security.MessageDigest.getInstance(hashAlgorithm)
                .digest(accessToken.getBytes(StandardCharsets.US_ASCII));
        builder.claim(
            "at_hash", Base64URL.encode(Arrays.copyOf(digest, digest.length / 2)).toString());
      } catch (java.security.NoSuchAlgorithmException ex) {
        throw new IllegalStateException(ex);
      }
    }

    JWSHeader header = new JWSHeader.Builder(alg).keyID(active.getKid()).type(type).build();

    SignedJWT jwt = new SignedJWT(header, builder.build());
    try {
      jwt.sign(signer);
    } catch (JOSEException e) {
      throw signingKeyUnavailable();
    }
    return jwt.serialize();
  }

  public Map<String, Object> publicJwks() {
    List<Key> keys = keyRepo.findByPublishedTrueOrderByCreatedAtDesc();
    List<Map<String, Object>> jwks = new ArrayList<>();
    for (Key k : keys) {
      Map<String, Object> jwk = toPublicJwk(k); // n,e,x5c... según tu formato
      jwks.add(jwk);
    }
    return Map.of("keys", jwks);
  }

  public String getActiveAlg() {
    List<Key> active = keyRepo.findByActiveTrue();
    if (active.stream().filter(key -> "RS256".equals(key.getAlg())).count() != 1)
      throw signingKeyUnavailable();
    return "RS256";
  }

  private static es.construk.authserver.exception.OAuthJsonException signingKeyUnavailable() {
    return new es.construk.authserver.exception.OAuthJsonException("temporarily_unavailable");
  }

  /**
   * Authorization hints identify a previous authentication; their expiration is not a new login.
   */
  public JWTClaimsSet validateAuthorizationHint(String value, String clientId) {
    var claims = verifyIdentityHint(value);
    if (!claims.getAudience().contains(clientId))
      throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
    return claims;
  }

  /** Expired logout hints are accepted only for a recent session of the same subject. */
  public JWTClaimsSet validateLogoutHint(String value, String currentSubject) {
    return validateLogoutHint(value, currentSubject, JWTClaimsSet::getSubject);
  }

  /** Validates a logout hint against a caller-resolved subject (for pairwise client subjects). */
  public JWTClaimsSet validateLogoutHint(
      String value,
      String currentSubject,
      Function<JWTClaimsSet, String> subjectResolver) {
    var claims = verifyIdentityHint(value);
    var now = java.time.Instant.now();
    String resolvedSubject = subjectResolver.apply(claims);
    if (resolvedSubject == null
        || (currentSubject != null && !currentSubject.equals(resolvedSubject))
        || (!claims.getExpirationTime().toInstant().isAfter(now)
            && (currentSubject == null
                || claims.getExpirationTime().toInstant().isBefore(now.minusSeconds(86400)))))
      throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
    return claims;
  }

  private JWTClaimsSet verifyIdentityHint(String value) {
    try {
      if (value == null || value.length() > 16384) throw new IllegalArgumentException();
      SignedJWT jwt = SignedJWT.parse(value);
      var type = jwt.getHeader().getType();
      if (type != null && !"JWT".equalsIgnoreCase(type.toString()))
        throw new IllegalArgumentException();
      var jwks = com.nimbusds.jose.jwk.JWKSet.parse(publicJwks());
      var key = jwks.getKeyByKeyId(jwt.getHeader().getKeyID());
      if (key == null || !jwt.getHeader().getAlgorithm().equals(key.getAlgorithm()))
        throw new IllegalArgumentException();
      JWSVerifier verifier;
      if (key instanceof com.nimbusds.jose.jwk.RSAKey rsa)
        verifier = new com.nimbusds.jose.crypto.RSASSAVerifier(rsa.toRSAPublicKey());
      else if (key instanceof com.nimbusds.jose.jwk.ECKey ec)
        verifier = new com.nimbusds.jose.crypto.ECDSAVerifier(ec.toECPublicKey());
      else throw new IllegalArgumentException();
      var claims = jwt.getJWTClaimsSet();
      if (!jwt.verify(verifier)
          || !issuer.equals(claims.getIssuer())
          || claims.getSubject() == null
          || claims.getSubject().isBlank()
          || claims.getAudience().size() != 1
          || claims.getIssueTime() == null
          || claims.getExpirationTime() == null
          || claims.getIssueTime().toInstant().isAfter(java.time.Instant.now().plusSeconds(60))
          || !claims.getExpirationTime().after(claims.getIssueTime()))
        throw new IllegalArgumentException();
      return claims;
    } catch (java.text.ParseException | JOSEException | IllegalArgumentException ex) {
      throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
    }
  }

  /* ==== helpers ==== */

  private static JWSSigner jwsSigner(String privatePem, JWSAlgorithm alg) {
    try {
      if (JWSAlgorithm.Family.RSA.contains(alg)) {
        RSAPrivateKey priv = PemUtils.readRsaPrivateKey(privatePem);
        return new RSASSASigner(priv);
      }
      if (JWSAlgorithm.Family.EC.contains(alg)) {
        ECPrivateKey priv = PemUtils.readEcPrivateKey(privatePem);
        return new ECDSASigner(priv);
      }
      throw new IllegalArgumentException("Unsupported alg: " + alg);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static Map<String, Object> toPublicJwk(Key k) {
    try {
      if ("RS256".equalsIgnoreCase(k.getAlg())
          || "RS384".equalsIgnoreCase(k.getAlg())
          || "RS512".equalsIgnoreCase(k.getAlg())) {
        RSAPublicKey pub = PemUtils.readRsaPublicKey(k.getPublicPem());
        return Map.of(
            "kty", "RSA",
            "kid", k.getKid(),
            "alg", k.getAlg(),
            "use", "sig",
            "n", b64uUnsigned(pub.getModulus()),
            "e", b64uUnsigned(pub.getPublicExponent()));
      }

      if ("ES256".equalsIgnoreCase(k.getAlg())
          || "ES384".equalsIgnoreCase(k.getAlg())
          || "ES512".equalsIgnoreCase(k.getAlg())) {
        var pub = PemUtils.readEcPublicKey(k.getPublicPem());
        var spec = pub.getParams();
        int coordLen = PemUtils.ecCoordinateLengthBytes(spec);

        byte[] x = PemUtils.leftPad(pub.getW().getAffineX().toByteArray(), coordLen);
        byte[] y = PemUtils.leftPad(pub.getW().getAffineY().toByteArray(), coordLen);

        String crv =
            switch (coordLen) {
              case 32 -> "P-256";
              case 48 -> "P-384";
              case 66 -> "P-521";
              default ->
                  throw new IllegalStateException(
                      "Curva EC no soportada (coordLen=" + coordLen + ")");
            };

        return Map.of(
            "kty",
            "EC",
            "kid",
            k.getKid(),
            "alg",
            k.getAlg(),
            "use",
            "sig",
            "crv",
            crv,
            "x",
            PemUtils.b64url(x),
            "y",
            PemUtils.b64url(y));
      }

      throw new UnsupportedOperationException("Alg no soportado: " + k.getAlg());
    } catch (Exception ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static String b64uUnsigned(BigInteger bi) {
    byte[] bytes = bi.toByteArray();
    if (bytes.length > 1 && bytes[0] == 0) {
      bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
    }
    return Base64URL.encode(bytes).toString();
  }
}
