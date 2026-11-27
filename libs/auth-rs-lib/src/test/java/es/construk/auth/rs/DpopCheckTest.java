package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.*;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

class DpopCheckTest {
  private static final String TOKEN = "access-token-value";

  @AfterEach
  void clear() {
    RequestContextHolder.resetRequestAttributes();
  }

  @Test
  void aBoundTokenNeedsTheDpopSchemeAndAValidProofOfItsKey() throws Exception {
    ECKey key = new ECKeyGenerator(Curve.P_256).generate();
    var manager = manager(Map.of("cnf", Map.of("jkt", key.computeThumbprint().toString())));

    request("Bearer " + TOKEN);
    assertThrows(OAuth2AuthenticationException.class, () -> manager.authenticate(token()));

    var r = request("DPoP " + TOKEN);
    assertThrows(OAuth2AuthenticationException.class, () -> manager.authenticate(token()));
    r.addHeader("DPoP", proof(key, "GET", "http://localhost/api/items"));
    assertNotNull(manager.authenticate(token()));

    var replay = request("DPoP " + TOKEN);
    replay.addHeader("DPoP", proof(new ECKeyGenerator(Curve.P_256).generate(), "GET", "http://localhost/api/items"));
    assertThrows(OAuth2AuthenticationException.class, () -> manager.authenticate(token()));

    var wrongUrl = request("DPoP " + TOKEN);
    wrongUrl.addHeader("DPoP", proof(key, "GET", "http://localhost/other"));
    assertThrows(OAuth2AuthenticationException.class, () -> manager.authenticate(token()));

    RequestContextHolder.resetRequestAttributes();
    assertThrows(OAuth2AuthenticationException.class, () -> manager.authenticate(token()));
  }

  @Test
  void anUnboundTokenStaysABearerToken() {
    var manager = manager(Map.of());
    assertNotNull(manager.authenticate(token()), "outside a request nothing changes");
    request("Bearer " + TOKEN);
    assertNotNull(manager.authenticate(token()));
    request("DPoP " + TOKEN);
    assertThrows(OAuth2AuthenticationException.class, () -> manager.authenticate(token()));
  }

  @Test
  void theResolverReadsBothSchemesFromTheHeaderOnly() {
    var resolver = new DpopBearerTokenResolver();
    assertNull(resolver.resolve(new MockHttpServletRequest()));
    assertEquals(TOKEN, resolver.resolve(request("Bearer " + TOKEN)));
    assertEquals(TOKEN, resolver.resolve(request("dpop " + TOKEN)));
    assertNull(resolver.resolve(request("Basic abc")));
    assertThrows(OAuth2AuthenticationException.class, () -> resolver.resolve(request("Bearer a b")));
    var twice = request("Bearer " + TOKEN);
    twice.addHeader("Authorization", "Bearer other");
    assertThrows(OAuth2AuthenticationException.class, () -> resolver.resolve(twice));
  }

  private static BearerAuthenticationManager manager(Map<String, Object> claims) {
    var verified =
        new VerifiedBearer("u1", "c1", List.of("api"), Set.of(), Instant.now().plusSeconds(60), claims);
    return new BearerAuthenticationManager(token -> verified, null);
  }

  private static BearerTokenAuthenticationToken token() {
    return new BearerTokenAuthenticationToken(TOKEN);
  }

  private static MockHttpServletRequest request(String authorization) {
    var r = new MockHttpServletRequest("GET", "/api/items");
    r.addHeader("Authorization", authorization);
    RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(r));
    return r;
  }

  private static String proof(ECKey key, String method, String uri) throws Exception {
    String ath = Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest(TOKEN.getBytes(StandardCharsets.US_ASCII)));
    var jwt = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(new JOSEObjectType("dpop+jwt")).jwk(key.toPublicJWK()).build(),
        new JWTClaimsSet.Builder().jwtID(UUID.randomUUID().toString()).claim("htm", method)
            .claim("htu", uri).claim("ath", ath).issueTime(new Date()).build());
    jwt.sign(new ECDSASigner(key));
    return jwt.serialize();
  }
}
