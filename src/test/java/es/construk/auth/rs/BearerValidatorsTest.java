package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class BearerValidatorsTest {

  private static final String ISS = "https://auth.test/auth-server";
  private static final Instant NOW = Instant.parse("2026-10-19T12:00:00Z");
  private static RSAKey key;
  private static RSAKey otherKey;

  @BeforeAll
  static void keys() throws Exception {
    key = new RSAKeyGenerator(2048).keyID("k1").generate();
    otherKey = new RSAKeyGenerator(2048).keyID("k1").generate();
  }

  private static AuthProperties props(BearerMode mode) {
    var p = new AuthProperties();
    p.setIssuer(ISS + "/");
    p.setAudience("orders");
    p.setClientId("rs");
    p.setClientSecret("secret");
    p.getBearer().setMode(mode);
    return p;
  }

  // ---------- introspection ----------

  private record Intro(IntrospectionBearerTokenValidator validator, MockRestServiceServer server) {}

  private static Intro intro() {
    var p = props(BearerMode.INTROSPECTION);
    RestTemplate rest = new AuthRsConfiguration().authRestTemplate(p);
    var server = MockRestServiceServer.bindTo(rest).build();
    return new Intro(
        new IntrospectionBearerTokenValidator(
            p.resolveBearer(), rest, Clock.fixed(NOW, ZoneOffset.UTC)),
        server);
  }

  private static String active(String extra) {
    return "{\"active\":true,\"iss\":\"" + ISS + "\",\"aud\":\"orders\",\"client_id\":\"web\","
        + "\"sub\":\"u1\",\"scope\":\"read  write\",\"exp\":" + NOW.plusSeconds(300).getEpochSecond()
        + ",\"iat\":" + NOW.getEpochSecond() + ",\"authorities\":[\"ROLE_admin\",\"\"]" + extra + "}";
  }

  @Test
  void introspectionAcceptsAnActiveAccessTokenForThisAudience() throws Exception {
    var i = intro();
    i.server.expect(requestTo(ISS + "/introspect"))
        .andExpect(method(HttpMethod.POST))
        .andExpect(header("Authorization", org.hamcrest.Matchers.startsWith("Basic ")))
        .andExpect(content().formDataContains(java.util.Map.of(
            "token", "tok", "token_type_hint", "access_token")))
        .andRespond(withSuccess(active(""), MediaType.APPLICATION_JSON));
    VerifiedBearer b = i.validator.validate("tok");
    assertEquals("u1", b.subject());
    assertEquals("web", b.clientId());
    assertEquals(List.of("orders"), b.audiences());
    assertEquals(java.util.Set.of("read", "write"), b.scopes());
    assertEquals(NOW.plusSeconds(300), b.expiresAt());
    i.server.verify();
  }

  @Test
  void introspectionRejectsInactiveForeignOrBrokenAnswers() {
    String exp = ",\"exp\":" + NOW.plusSeconds(300).getEpochSecond();
    List<String> bad = List.of(
        "{\"active\":false}",
        "{\"active\":\"true\",\"iss\":\"" + ISS + "\",\"aud\":\"orders\",\"client_id\":\"web\"" + exp + "}",
        "{\"active\":true,\"iss\":\"https://other\",\"aud\":\"orders\",\"client_id\":\"web\"" + exp + "}",
        "{\"active\":true,\"iss\":\"" + ISS + "\",\"aud\":[\"billing\"],\"client_id\":\"web\"" + exp + "}",
        "{\"active\":true,\"iss\":\"" + ISS + "\",\"aud\":\"orders\",\"client_id\":\"web\"}",
        "{\"active\":true,\"iss\":\"" + ISS + "\",\"aud\":\"orders\",\"client_id\":\"web\",\"exp\":"
            + NOW.minusSeconds(61).getEpochSecond() + "}",
        "{\"active\":true,\"iss\":\"" + ISS + "\",\"aud\":\"orders\"" + exp + "}",
        "{\"active\":true,\"iss\":\"" + ISS + "\",\"aud\":\"orders\",\"client_id\":\"web\",\"nbf\":"
            + NOW.plusSeconds(120).getEpochSecond() + exp + "}",
        "{\"active\":true,\"iss\":\"" + ISS + "\",\"aud\":\"orders\",\"client_id\":\"web\",\"iat\":"
            + NOW.plusSeconds(120).getEpochSecond() + exp + "}");
    for (String body : bad) {
      var i = intro();
      i.server.expect(requestTo(ISS + "/introspect"))
          .andRespond(withSuccess(body, MediaType.APPLICATION_JSON));
      assertThrows(InvalidBearerException.class, () -> i.validator.validate("tok"), body);
    }
  }

  @Test
  void introspectionFailsClosedWhenTheOpFailsOrRedirects() {
    for (HttpStatus status : List.of(HttpStatus.INTERNAL_SERVER_ERROR, HttpStatus.UNAUTHORIZED)) {
      var i = intro();
      i.server.expect(requestTo(ISS + "/introspect")).andRespond(withStatus(status));
      assertThrows(InvalidBearerException.class, () -> i.validator.validate("tok"));
    }
    var i = intro();
    i.server.expect(requestTo(ISS + "/introspect"))
        .andRespond(withStatus(HttpStatus.FOUND).location(java.net.URI.create("https://evil/")));
    assertThrows(InvalidBearerException.class, () -> i.validator.validate("tok"));
    var empty = intro();
    empty.server.expect(requestTo(ISS + "/introspect")).andRespond(withSuccess());
    assertThrows(InvalidBearerException.class, () -> empty.validator.validate("tok"));
    assertThrows(InvalidBearerException.class, () -> intro().validator.validate(" "));
    assertThrows(InvalidBearerException.class, () -> intro().validator.validate(null));
  }

  @Test
  void validatorsRefuseSettingsOfAnotherMode() {
    var jwt = props(BearerMode.JWT).resolveBearer();
    var in = props(BearerMode.INTROSPECTION).resolveBearer();
    assertThrows(IllegalArgumentException.class,
        () -> new IntrospectionBearerTokenValidator(jwt, new RestTemplate()));
    assertThrows(IllegalArgumentException.class,
        () -> new IntrospectionBearerTokenValidator(null, new RestTemplate()));
    assertThrows(IllegalArgumentException.class,
        () -> JwtBearerTokenValidator.create(in, new RestTemplate()));
    assertThrows(IllegalArgumentException.class,
        () -> JwtBearerTokenValidator.create(null, new RestTemplate()));
    assertThrows(IllegalArgumentException.class,
        () -> new JwtBearerTokenValidator(in, null, Clock.systemUTC()));
  }

  // ---------- local JWT ----------

  private static String jwt(RSAKey signer, JOSEObjectType typ, Consumer<JWTClaimsSet.Builder> c)
      throws Exception {
    var claims = new JWTClaimsSet.Builder()
        .issuer(ISS).audience("orders").subject("u1")
        .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300)))
        .claim("client_id", "web").claim("scope", "read")
        .claim("authorities", List.of("ROLE_admin"));
    c.accept(claims);
    var jws = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signer.getKeyID()).type(typ).build(),
        claims.build());
    jws.sign(new RSASSASigner(signer));
    return jws.serialize();
  }

  private static JwtBearerTokenValidator jwtValidator(AuthProperties p) {
    RestTemplate rest = AuthRsConfiguration.plainRestTemplate(p);
    var server = MockRestServiceServer.bindTo(rest).ignoreExpectOrder(true).build();
    server.expect(org.springframework.test.web.client.ExpectedCount.manyTimes(),
            requestTo(ISS + "/.well-known/openid-configuration"))
        .andRespond(withSuccess("{\"issuer\":\"" + ISS + "\",\"jwks_uri\":\"" + ISS + "/jwks\"}",
            MediaType.APPLICATION_JSON));
    server.expect(org.springframework.test.web.client.ExpectedCount.manyTimes(),
            requestTo(ISS + "/jwks"))
        .andRespond(withSuccess(new JWKSet(key.toPublicJWK()).toString(), MediaType.APPLICATION_JSON));
    return JwtBearerTokenValidator.create(p.resolveBearer(), rest);
  }

  @Test
  void jwtAcceptsAnAccessTokenFromDiscoveredKeys() throws Exception {
    var v = jwtValidator(props(BearerMode.JWT));
    VerifiedBearer b = v.validate(jwt(key, new JOSEObjectType("at+jwt"), c -> {}));
    assertEquals("u1", b.subject());
    assertEquals("web", b.clientId());
    assertTrue(b.scopes().contains("read"));
  }

  @Test
  void jwtRejectsIdTokensOtherKeysAudiencesAndExpiredTokens() throws Exception {
    var v = jwtValidator(props(BearerMode.JWT));
    List<String> bad = List.of(
        jwt(key, JOSEObjectType.JWT, c -> {}),
        jwt(key, null, c -> {}),
        jwt(otherKey, new JOSEObjectType("at+jwt"), c -> {}),
        jwt(key, new JOSEObjectType("at+jwt"), c -> c.audience("billing")),
        jwt(key, new JOSEObjectType("at+jwt"), c -> c.issuer("https://other")),
        jwt(key, new JOSEObjectType("at+jwt"),
            c -> c.expirationTime(Date.from(Instant.now().minusSeconds(120)))),
        jwt(key, new JOSEObjectType("at+jwt"), c -> c.claim("client_id", null)),
        "opaque-reference-token",
        "");
    for (String token : bad) {
      assertThrows(InvalidBearerException.class, () -> v.validate(token), token);
    }
  }

  @Test
  void jwtRejectsHmacAndAlgorithmsOutsideTheProfile() throws Exception {
    var v = jwtValidator(props(BearerMode.JWT));
    var claims = new JWTClaimsSet.Builder().issuer(ISS).audience("orders").claim("client_id", "web")
        .expirationTime(Date.from(Instant.now().plusSeconds(300))).build();
    var hs = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256)
        .type(new JOSEObjectType("at+jwt")).build(), claims);
    hs.sign(new MACSigner(new byte[32]));
    assertThrows(InvalidBearerException.class, () -> v.validate(hs.serialize()));

    var p = props(BearerMode.JWT);
    p.getBearer().setJwtAlgorithms(List.of("ES256"));
    var es = jwtValidator(p);
    assertThrows(InvalidBearerException.class,
        () -> es.validate(jwt(key, new JOSEObjectType("at+jwt"), c -> {})));
  }

  @Test
  void discoveryMustMatchTheIssuerAndKeepKeysOnItsOrigin() {
    var settings = props(BearerMode.JWT).resolveBearer();
    for (String doc : List.of(
        "{\"issuer\":\"https://other\",\"jwks_uri\":\"" + ISS + "/jwks\"}",
        "{\"issuer\":\"" + ISS + "\"}",
        "{\"issuer\":\"" + ISS + "\",\"jwks_uri\":\"https://cdn.example/jwks\"}",
        "{\"issuer\":\"" + ISS + "\",\"jwks_uri\":\"http://auth.test/jwks\"}",
        "{\"issuer\":\"" + ISS + "\",\"jwks_uri\":\"https://auth.test:444/jwks\"}")) {
      RestTemplate rest = new RestTemplate();
      MockRestServiceServer.bindTo(rest).build()
          .expect(requestTo(ISS + "/.well-known/openid-configuration"))
          .andRespond(withSuccess(doc, MediaType.APPLICATION_JSON));
      assertThrows(IllegalStateException.class,
          () -> JwtBearerTokenValidator.discoverJwks(settings, rest), doc);
    }
    RestTemplate down = new RestTemplate();
    MockRestServiceServer.bindTo(down).build()
        .expect(requestTo(ISS + "/.well-known/openid-configuration"))
        .andRespond(withServerError());
    assertThrows(IllegalStateException.class,
        () -> JwtBearerTokenValidator.discoverJwks(settings, down));
    RestTemplate empty = new RestTemplate();
    MockRestServiceServer.bindTo(empty).build()
        .expect(requestTo(ISS + "/.well-known/openid-configuration"))
        .andRespond(withSuccess());
    assertThrows(IllegalStateException.class,
        () -> JwtBearerTokenValidator.discoverJwks(settings, empty));
  }

  @Test
  void configuredJwksSkipsDiscovery() throws Exception {
    var p = props(BearerMode.JWT);
    p.getBearer().setJwksUri(ISS + "/keys");
    RestTemplate rest = new RestTemplate();
    MockRestServiceServer.bindTo(rest).build()
        .expect(requestTo(ISS + "/keys"))
        .andRespond(withSuccess(new JWKSet(key.toPublicJWK()).toString(), MediaType.APPLICATION_JSON));
    var v = JwtBearerTokenValidator.create(p.resolveBearer(), rest);
    assertEquals("u1", v.validate(jwt(key, new JOSEObjectType("at+jwt"), c -> {})).subject());
  }

  // ---------- Spring Security integration ----------

  @Test
  void managerTurnsAVerifiedBearerIntoAnAuthentication() {
    var settings = props(BearerMode.INTROSPECTION).resolveBearer();
    var verified = new VerifiedBearer(null, "svc", List.of("orders"), java.util.Set.of("read"), NOW,
        java.util.Map.of("roles", List.of("ROLE_ORDERS_admin"),
            "authorities", List.of("ROLE_GLOBAL_superadmin")));
    var manager = new BearerAuthenticationManager(token -> verified, settings);
    var auth = manager.authenticate(new BearerTokenAuthenticationToken("tok"));
    assertTrue(auth.isAuthenticated());
    assertEquals("svc", auth.getName());
    assertSame(verified, auth.getPrincipal());
    assertEquals("tok", auth.getCredentials());
    assertEquals(List.of("SCOPE_read", "ROLE_ORDERS_admin"),
        auth.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
    var user = new VerifiedBearer("u1", "web", List.of("orders"), null, NOW, null);
    assertEquals("u1", new BearerAuthenticationManager(t -> user, settings)
        .authenticate(new BearerTokenAuthenticationToken("tok")).getName());
    assertTrue(new BearerAuthenticationManager(t -> user, settings)
        .authenticate(new BearerTokenAuthenticationToken("tok")).getAuthorities().isEmpty());
    assertNull(manager.authenticate(new UsernamePasswordAuthenticationToken("a", "b")));
  }

  @Test
  void managerAnswersInvalidTokenOnRejection() {
    var manager = new BearerAuthenticationManager(t -> { throw new InvalidBearerException("no"); }, null);
    var ex = assertThrows(OAuth2AuthenticationException.class,
        () -> manager.authenticate(new BearerTokenAuthenticationToken("tok")));
    assertEquals("invalid_token", ex.getError().getErrorCode());
  }

  @Test
  void beansExistOnlyWhenABearerModeIsSelected() {
    var condition = new AuthRsConfiguration.BearerEnabled();
    for (var entry : java.util.Map.of("", false, "NONE", false, " none ", false,
        "JWT", true, "introspection", true).entrySet()) {
      var env = new MockEnvironment();
      if (!entry.getKey().isEmpty()) env.setProperty("auth.server.bearer.mode", entry.getKey());
      var ctx = org.mockito.Mockito.mock(org.springframework.context.annotation.ConditionContext.class);
      org.mockito.Mockito.when(ctx.getEnvironment()).thenReturn(env);
      assertEquals(entry.getValue(), condition.matches(ctx, null), entry.getKey());
    }
    var cfg = new AuthRsConfiguration();
    var p = props(BearerMode.INTROSPECTION);
    var v = cfg.authBearerTokenValidator(p.resolveBearer(), cfg.authRestTemplate(p), p);
    assertInstanceOf(IntrospectionBearerTokenValidator.class, v);
    assertNotNull(cfg.authBearerAuthenticationManager(v, p.resolveBearer()));
    var none = new AuthProperties();
    assertThrows(IllegalStateException.class,
        () -> cfg.authBearerTokenValidator(none.resolveBearer(), new RestTemplate(), none));
    var jp = props(BearerMode.JWT);
    jp.getBearer().setJwksUri(ISS + "/jwks");
    assertInstanceOf(JwtBearerTokenValidator.class,
        cfg.authBearerTokenValidator(jp.resolveBearer(), new RestTemplate(), jp));
  }
}
