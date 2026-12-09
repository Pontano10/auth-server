package es.construk.authserver.bff;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;

class BffOidcClientTest {
  static final String ISSUER = "https://id.test/auth-server";
  static final URI DISCOVERY = URI.create(ISSUER + "/.well-known/openid-configuration");

  private final BffHttp http = mock(BffHttp.class);
  private final BffOidcClient client = new BffOidcClient(properties(), http);

  private static BffPortalAdminProperties properties() {
    var p = new BffPortalAdminProperties();
    p.setIssuer(ISSUER);
    p.setClientSecret("s:e%cret".repeat(5));
    p.setOrigin("https://id.test");
    return p;
  }

  private void discovery(String json) throws IOException {
    when(http.get(DISCOVERY)).thenReturn(new BffHttp.Response(200, json, Map.of()));
  }

  private static String doc(String issuer, String token) {
    return """
        {"issuer":"%s","authorization_endpoint":"%s/authorize","token_endpoint":"%s",
         "jwks_uri":"%s/jwks"}"""
        .formatted(issuer, ISSUER, token, ISSUER);
  }

  @Test
  void sessionLimitsAreOptionalButMustBeCompletePositiveBoundedIntegers() throws Exception {
    discovery(doc(ISSUER, ISSUER + "/token"));
    String prefix = "\"token_type\":\"Bearer\",\"access_token\":\"a\",\"expires_in\":60,\"refresh_token\":\"r\"";
    for (String limits : new String[] {
        ",\"refresh_expires_in\":0,\"refresh_idle_timeout\":600",
        ",\"refresh_expires_in\":3600",
        ",\"refresh_idle_timeout\":600",
        ",\"refresh_expires_in\":7776001,\"refresh_idle_timeout\":600",
        ",\"refresh_expires_in\":3600,\"refresh_idle_timeout\":1.5",
        ",\"refresh_expires_in\":null,\"refresh_idle_timeout\":600",
        ",\"refresh_expires_in\":\"3600\",\"refresh_idle_timeout\":600"}) {
      when(http.postForm(any(), anyString(), anyString())).thenReturn(
          new BffHttp.Response(200, "{" + prefix + limits + "}", Map.of()));
      assertThrows(BffOidcClient.OidcException.class, () -> client.refresh("r"), limits);
    }
    when(http.postForm(any(), anyString(), anyString())).thenReturn(
        new BffHttp.Response(200, "{" + prefix
            + ",\"refresh_expires_in\":86400,\"refresh_idle_timeout\":1800}", Map.of()));
    var tokens = client.refresh("r");
    assertEquals(86400L, tokens.refreshExpiresIn());
    assertEquals(1800L, tokens.refreshIdleTimeout());
    when(http.postForm(any(), anyString(), anyString())).thenReturn(
        new BffHttp.Response(200, "{" + prefix + "}", Map.of()));
    assertNull(client.refresh("r").refreshExpiresIn());
  }

  @Test
  void discoveryMustComeFromTheIssuerAndIsCached() throws Exception {
    discovery(doc(ISSUER, ISSUER + "/token"));
    var d = client.discovery();
    assertEquals(URI.create(ISSUER + "/token"), d.token());
    assertNull(d.revocation());
    client.discovery();
    verify(http, times(1)).get(DISCOVERY);
  }

  @Test
  void internalBackchannelKeepsPublicDiscoveryUrlsForTheBrowser() throws Exception {
    var internal = URI.create("http://gateway:8080");
    var configured = properties();
    configured.setBackchannelOrigin(internal.toString());
    var backchannelClient = new BffOidcClient(configured, http);
    URI internalDiscovery = URI.create(internal + "/auth-server/.well-known/openid-configuration");
    when(http.get(internalDiscovery))
        .thenReturn(new BffHttp.Response(200, doc(ISSUER, ISSUER + "/token"), Map.of()));

    var metadata = backchannelClient.discovery();

    assertEquals(URI.create(ISSUER + "/authorize"), metadata.authorization());
    assertEquals(URI.create(ISSUER + "/token"), metadata.token());
    when(http.postForm(eq(URI.create(internal + "/auth-server/token")), anyString(), anyString()))
        .thenReturn(
            new BffHttp.Response(
                200,
                "{\"token_type\":\"Bearer\",\"access_token\":\"a\",\"expires_in\":60}",
                Map.of()));

    assertEquals("a", backchannelClient.refresh("r").accessToken());
    verify(http).get(internalDiscovery);
    verify(http).postForm(eq(URI.create(internal + "/auth-server/token")), anyString(), anyString());
  }

  @Test
  void foreignOrBrokenDiscoveryFailsClosed() throws Exception {
    for (String json :
        new String[] {
          doc("https://evil.test", ISSUER + "/token"),
          doc(ISSUER, "https://evil.test/token"),
          doc(ISSUER, "http://id.test/auth-server/token"),
          "{\"issuer\":\"" + ISSUER + "\"}",
          "not json"
        }) {
      var fresh = new BffOidcClient(properties(), http);
      discovery(json);
      assertThrows(BffOidcClient.OidcException.class, fresh::discovery, json);
    }
    when(http.get(DISCOVERY)).thenReturn(new BffHttp.Response(500, "", Map.of()));
    assertThrows(BffOidcClient.OidcException.class, new BffOidcClient(properties(), http)::discovery);
    when(http.get(DISCOVERY)).thenThrow(new IOException("down"));
    assertThrows(BffOidcClient.OidcException.class, new BffOidcClient(properties(), http)::discovery);
  }

  @Test
  void tokenResponsesAreCheckedAndCredentialsFormEncoded() throws Exception {
    discovery(doc(ISSUER, ISSUER + "/token"));
    URI token = URI.create(ISSUER + "/token");
    assertTrue(client.basic().startsWith("Basic "));
    String decoded =
        new String(java.util.Base64.getDecoder().decode(client.basic().substring(6)));
    assertTrue(decoded.startsWith("portal-admin-bff:s%3Ae%25cret"), decoded);
    for (String body :
        new String[] {
          "{\"token_type\":\"mac\",\"access_token\":\"a\",\"expires_in\":1}",
          "{\"token_type\":\"Bearer\",\"expires_in\":1}",
          "{\"token_type\":\"Bearer\",\"access_token\":\"a\"}"
        }) {
      when(http.postForm(eq(token), anyString(), anyString()))
          .thenReturn(new BffHttp.Response(200, body, Map.of()));
      assertThrows(BffOidcClient.OidcException.class, () -> client.refresh("r"), body);
    }
    when(http.postForm(eq(token), anyString(), anyString()))
        .thenReturn(new BffHttp.Response(400, "{\"error\":\"invalid_grant\"}", Map.of()));
    assertThrows(BffOidcClient.OidcException.class, () -> client.refresh("r"));
    when(http.postForm(eq(token), anyString(), anyString()))
        .thenReturn(
            new BffHttp.Response(
                200,
                "{\"token_type\":\"bearer\",\"access_token\":\"a\",\"expires_in\":60,\"refresh_token\":\"r2\"}",
                Map.of()));
    var set = client.refresh("r");
    assertEquals("r2", set.refreshToken());
    assertNull(set.idToken());
    assertEquals("TokenSet[redacted]", set.toString());
  }

  @Test
  void forgedTokensDoNotDownloadTheKeysAgainBeforeTheInterval() throws Exception {
    var now = new java.util.concurrent.atomic.AtomicReference<>(java.time.Instant.parse("2026-12-09T10:00:00Z"));
    var clock =
        new java.time.Clock() {
          public java.time.ZoneId getZone() { return java.time.ZoneOffset.UTC; }
          public java.time.Clock withZone(java.time.ZoneId zone) { return this; }
          public java.time.Instant instant() { return now.get(); }
        };
    var limited = new BffOidcClient(properties(), http, clock);
    discovery(doc(ISSUER, ISSUER + "/token"));
    URI jwks = URI.create(ISSUER + "/jwks");
    when(http.get(jwks)).thenReturn(new BffHttp.Response(200, "{\"keys\":[]}", Map.of()));
    var other = new com.nimbusds.jose.jwk.gen.RSAKeyGenerator(2048).keyID("x").generate();
    var forged =
        new com.nimbusds.jwt.SignedJWT(
            new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.RS256)
                .type(new com.nimbusds.jose.JOSEObjectType("logout+jwt")).keyID("x").build(),
            new com.nimbusds.jwt.JWTClaimsSet.Builder().issuer(ISSUER).build());
    forged.sign(new com.nimbusds.jose.crypto.RSASSASigner(other));
    for (int i = 0; i < 20; i++)
      assertThrows(BffOidcClient.OidcException.class, () -> limited.validateLogoutToken(forged.serialize()));
    verify(http, times(1)).get(jwks);
    now.set(now.get().plus(BffOidcClient.JWKS_RELOAD_INTERVAL));
    assertThrows(BffOidcClient.OidcException.class, () -> limited.validateLogoutToken(forged.serialize()));
    verify(http, times(2)).get(jwks);
  }

  @Test
  void unsignedOrUnknownTokensAreRejected() throws Exception {
    discovery(doc(ISSUER, ISSUER + "/token"));
    when(http.get(URI.create(ISSUER + "/jwks")))
        .thenReturn(new BffHttp.Response(200, "{\"keys\":[]}", Map.of()));
    String unsigned =
        new com.nimbusds.jwt.PlainJWT(new com.nimbusds.jwt.JWTClaimsSet.Builder().build())
            .serialize();
    assertThrows(BffOidcClient.OidcException.class, () -> client.validateIdToken(unsigned, "n"));
    assertThrows(BffOidcClient.OidcException.class, () -> client.validateIdToken("x.y.z", "n"));
  }

  @Test
  void idTokenClaimsAreCheckedAfterTheSignature() throws Exception {
    var key = new com.nimbusds.jose.jwk.gen.RSAKeyGenerator(2048).keyID("k").generate();
    discovery(doc(ISSUER, ISSUER + "/token"));
    when(http.get(URI.create(ISSUER + "/jwks")))
        .thenReturn(
            new BffHttp.Response(
                200, new com.nimbusds.jose.jwk.JWKSet(key.toPublicJWK()).toString(), Map.of()));
    java.util.function.Function<java.util.function.Consumer<com.nimbusds.jwt.JWTClaimsSet.Builder>, String>
        sign =
            change -> {
              var now = java.time.Instant.now();
              var b =
                  new com.nimbusds.jwt.JWTClaimsSet.Builder()
                      .issuer(ISSUER)
                      .subject("u")
                      .audience("portal-admin-bff")
                      .issueTime(java.util.Date.from(now))
                      .expirationTime(java.util.Date.from(now.plusSeconds(60)))
                      .claim("nonce", "n");
              change.accept(b);
              try {
                var jwt =
                    new com.nimbusds.jwt.SignedJWT(
                        new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.RS256)
                            .keyID("k")
                            .build(),
                        b.build());
                jwt.sign(new com.nimbusds.jose.crypto.RSASSASigner(key));
                return jwt.serialize();
              } catch (Exception ex) {
                throw new IllegalStateException(ex);
              }
            };
    assertEquals("u", client.validateIdToken(sign.apply(b -> {}), "n").getSubject());
    assertEquals(
        "u",
        client
            .validateIdToken(
                sign.apply(b -> b.audience(java.util.List.of("portal-admin-bff", "x")).claim("azp", "portal-admin-bff")),
                "n")
            .getSubject());
    java.util.List<java.util.function.Consumer<com.nimbusds.jwt.JWTClaimsSet.Builder>> bad =
        java.util.List.of(
            b -> b.claim("azp", "other"),
            b -> b.audience((String) null),
            b -> b.expirationTime(null),
            b -> b.issueTime(null),
            b -> b.issueTime(java.util.Date.from(java.time.Instant.now().plusSeconds(600))),
            b -> b.subject(null),
            b -> b.subject(" "));
    for (var change : bad) {
      String token = sign.apply(change);
      assertThrows(BffOidcClient.OidcException.class, () -> client.validateIdToken(token, "n"));
    }
    String good = sign.apply(b -> {});
    assertThrows(BffOidcClient.OidcException.class, () -> client.validateIdToken(good, null));
  }
}
