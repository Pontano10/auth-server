package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.Client;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.Jwt;

/** Unit checks of the DPoP proof verifier that the end-to-end flow does not reach. */
class DpopProofServiceTest {
  static final String ISSUER = "https://auth.test/auth-server";
  JdbcTemplate jdbc = mock(JdbcTemplate.class);
  JwtService jwtService = mock(JwtService.class);
  DpopProofService service = new DpopProofService(jdbc, jwtService);
  ECKey key;

  @BeforeEach
  void setUp() throws Exception {
    key = new ECKeyGenerator(Curve.P_256).generate();
    when(jwtService.getIssuer()).thenReturn(ISSUER);
    when(jdbc.update(anyString(), any(Object[].class))).thenReturn(1);
  }

  Client client(boolean dpop) {
    Client c = new Client();
    c.setDpopBoundAccessTokens(dpop);
    return c;
  }

  String proof(String jti, Instant iat) throws Exception {
    var claims = new JWTClaimsSet.Builder().claim("htm", "POST").claim("htu", ISSUER + "/token");
    if (jti != null) claims.jwtID(jti);
    if (iat != null) claims.issueTime(Date.from(iat));
    SignedJWT jwt =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType("dpop+jwt"))
                .jwk(key.toPublicJWK())
                .build(),
            claims.build());
    jwt.sign(new ECDSASigner(key));
    return jwt.serialize();
  }

  DpopProofService.Proofs proofs(String... values) {
    return new DpopProofService.Proofs(List.of(values));
  }

  @Test
  void aClientWithoutDpopKeepsBearerTokensUnlessTheKeyMustBeKept() throws Exception {
    assertNull(service.bindTokenRequest(client(false), DpopProofService.Proofs.none(), false));
    assertNull(service.bindTokenRequest(client(false), null, false));
    assertInvalid(() -> service.bindTokenRequest(client(false), DpopProofService.Proofs.none(), true));
    String jkt = service.bindTokenRequest(client(false), proofs(proof("a", Instant.now())), true);
    assertEquals(key.computeThumbprint().toString(), jkt);
  }

  @Test
  void exactlyOneProofIsRequired() throws Exception {
    assertTrue(new DpopProofService.Proofs(null).values().isEmpty());
    assertInvalid(() -> service.bindTokenRequest(client(true), null, false));
    assertInvalid(() -> service.bindTokenRequest(client(true), proofs(), false));
    String p = proof("b", Instant.now());
    assertInvalid(() -> service.bindTokenRequest(client(true), proofs(p, p), false));
  }

  @Test
  void malformedOrOversizedProofsAreRefused() {
    assertInvalid(() -> service.verify(null, "POST", ISSUER + "/token"));
    assertInvalid(() -> service.verify(" ", "POST", ISSUER + "/token"));
    assertInvalid(() -> service.verify("x".repeat(8193), "POST", ISSUER + "/token"));
    assertInvalid(() -> service.verify("not.a.jwt", "POST", ISSUER + "/token"));
  }

  @Test
  void aReusedProofOrOneWithoutJtiIsRefused() throws Exception {
    when(jdbc.update(anyString(), any(Object[].class))).thenReturn(0);
    String replayed = proof("c", Instant.now());
    assertInvalid(() -> service.bindTokenRequest(client(true), proofs(replayed), false));
    when(jdbc.update(anyString(), any(Object[].class))).thenReturn(1);
    String noJti = proof(null, Instant.now());
    assertInvalid(() -> service.bindTokenRequest(client(true), proofs(noJti), false));
    String blankJti = proof(" ", Instant.now());
    assertInvalid(() -> service.bindTokenRequest(client(true), proofs(blankJti), false));
    String noIat = proof(UUID.randomUUID().toString(), null);
    assertInvalid(() -> service.bindTokenRequest(client(true), proofs(noIat), false));
  }

  @Test
  void theThumbprintNeedsAPublicJwkInTheHeader() throws Exception {
    Jwt noJwk = jwt(Map.of("alg", "ES256"));
    assertNull(DpopProofService.thumbprint(noJwk));
    assertNull(DpopProofService.thumbprint(jwt(Map.of("alg", "ES256", "jwk", Map.of("kty", "??")))));
    assertNotNull(DpopProofService.thumbprint(jwt(Map.of("alg", "ES256", "jwk", key.toPublicJWK().toJSONObject()))));
  }

  static Jwt jwt(Map<String, Object> headers) {
    return new Jwt("t", Instant.now(), Instant.now().plusSeconds(60), headers, Map.of("sub", "x"));
  }

  static void assertInvalid(org.junit.jupiter.api.function.Executable call) {
    var ex = assertThrows(OAuthJsonException.class, call);
    assertNotNull(ex);
  }
}
