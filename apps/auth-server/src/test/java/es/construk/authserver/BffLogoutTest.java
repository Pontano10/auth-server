package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import es.construk.authserver.bff.*;
import jakarta.servlet.http.Cookie;
import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** BFF-02 step 5: portal logout, refresh token revocation and OIDC back-channel logout. */
@TestPropertySource(
    properties = {
      "bff.portal-admin.issuer=https://auth.test/auth-server",
      "bff.portal-admin.client-secret=bff-test-only-secret-with-32-characters",
      "bff.portal-admin.origin=https://auth.test"
    })
class BffLogoutTest extends SecurityFlowTestSupport {
  static final String ISSUER = "https://auth.test/auth-server";
  static final String EVENT = "http://schemas.openid.net/event/backchannel-logout";
  static final URI REVOKE = URI.create(ISSUER + "/revoke");
  static RSAKey key;

  @MockitoBean BffHttp http;
  @Autowired BffSessionStore store;
  @Autowired es.construk.authserver.bff.BffOidcClient oidc;

  @BeforeAll
  static void keys() throws Exception {
    key = new RSAKeyGenerator(2048).keyID("bcl").generate();
  }

  @BeforeEach
  void op() throws Exception {
    // The context is shared with BffLoginFlowTest, whose OP signs with another key: since P1.5 an
    // unknown key reloads the JWKS at most once a minute, so start from an empty cache.
    org.springframework.test.util.ReflectionTestUtils.setField(oidc, "jwks", null);
    org.springframework.test.util.ReflectionTestUtils.setField(oidc, "jwksLoadedAt", null);
    when(http.get(URI.create(ISSUER + "/.well-known/openid-configuration")))
        .thenReturn(
            new BffHttp.Response(
                200,
                """
                {"issuer":"%1$s","authorization_endpoint":"%1$s/authorize",
                 "token_endpoint":"%1$s/token","jwks_uri":"%1$s/jwks",
                 "revocation_endpoint":"%1$s/revoke","end_session_endpoint":"%1$s/logout","userinfo_endpoint":"%1$s/userinfo"}"""
                    .formatted(ISSUER),
                Map.of()));
    when(http.get(URI.create(ISSUER + "/jwks")))
        .thenReturn(new BffHttp.Response(200, new JWKSet(key.toPublicJWK()).toString(), Map.of()));
  }

  String session(String sub, String sid) {
    Instant now = Instant.now();
    return store.create(
        new BffSession(sub, sid, "alice", "Alice", List.of("pwd"), now,
            new BffSession.Tokens("at", now.plusSeconds(300), "rt-" + sid, "id-" + sid),
            "csrf-1", now, now, now.plusSeconds(3600)));
  }

  static String token(String typ, Consumer<JWTClaimsSet.Builder> custom) throws Exception {
    Instant now = Instant.now();
    var claims =
        new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject("user-1")
            .audience("portal-admin-bff")
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(120)))
            .jwtID(UUID.randomUUID().toString())
            .claim("sid", "sid-1")
            .claim("events", Map.of(EVENT, Map.of()));
    custom.accept(claims);
    var header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("bcl");
    if (typ != null) header.type(new JOSEObjectType(typ));
    var jwt = new SignedJWT(header.build(), claims.build());
    jwt.sign(new RSASSASigner(key));
    return jwt.serialize();
  }

  @Test
  void logoutNeedsCsrfRevokesAndReturnsTheEndSessionUrl() throws Exception {
    String id = session("user-1", "sid-1");
    Cookie cookie = new Cookie(BffCookies.SESSION, id);
    mvc.perform(post("/bff/portal-admin/logout").cookie(cookie).header("Origin", "https://auth.test"))
        .andExpect(status().isForbidden());
    mvc.perform(post("/bff/portal-admin/logout").cookie(cookie)
            .header("X-CSRF-Token", "csrf-1").header("Origin", "https://evil.test"))
        .andExpect(status().isForbidden());
    assertTrue(store.find(id).isPresent());
    mvc.perform(post("/bff/portal-admin/logout").cookie(cookie)
            .header("X-CSRF-Token", "csrf-1").header("Origin", "https://auth.test"))
        .andExpect(status().isOk())
        .andExpect(header().string("Cache-Control", "no-store"))
        .andExpect(header().string("Set-Cookie", org.hamcrest.Matchers.containsString("Max-Age=0")))
        .andExpect(jsonPath("$.logoutUrl").value(
            ISSUER + "/logout?client_id=portal-admin-bff&post_logout_redirect_uri="
                + java.net.URLEncoder.encode("https://auth.test/auth-server/portal-admin/login", java.nio.charset.StandardCharsets.UTF_8)
                + "&id_token_hint=id-sid-1"));
    assertTrue(store.find(id).isEmpty());
    verify(http).postForm(eq(REVOKE), anyString(), eq("token=rt-sid-1&token_type_hint=refresh_token"));
  }

  @Test
  void logoutWithoutASessionOnlyNeedsTheSameOrigin() throws Exception {
    mvc.perform(post("/bff/portal-admin/logout").header("Origin", "https://evil.test"))
        .andExpect(status().isForbidden());
    mvc.perform(post("/bff/portal-admin/logout").header("Sec-Fetch-Site", "same-origin"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.logoutUrl").value("https://auth.test/auth-server/portal-admin/login"));
    verify(http, never()).postForm(eq(REVOKE), anyString(), anyString());
  }

  @Test
  void aFailedRevocationDoesNotBlockTheLogout() throws Exception {
    when(http.postForm(eq(REVOKE), anyString(), anyString())).thenThrow(new IOException("down"));
    String id = session("user-1", "sid-1");
    mvc.perform(post("/bff/portal-admin/logout").cookie(new Cookie(BffCookies.SESSION, id))
            .header("X-CSRF-Token", "csrf-1").header("Sec-Fetch-Site", "same-origin"))
        .andExpect(status().isOk());
    assertTrue(store.find(id).isEmpty());
  }

  @Test
  void backchannelEndsTheSessionBySidAndRejectsReplays() throws Exception {
    String target = session("user-1", "sid-1");
    String other = session("user-1", "sid-2");
    String token = token("logout+jwt", c -> {});
    mvc.perform(post("/bff/portal-admin/backchannel-logout")
            .contentType("application/x-www-form-urlencoded").param("logout_token", token))
        .andExpect(status().isOk());
    assertTrue(store.find(target).isEmpty());
    assertTrue(store.find(other).isPresent());
    mvc.perform(post("/bff/portal-admin/backchannel-logout")
            .contentType("application/x-www-form-urlencoded").param("logout_token", token))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
    // An OP retry (new jti) for a session already closed is idempotent and spares the others.
    mvc.perform(post("/bff/portal-admin/backchannel-logout")
            .contentType("application/x-www-form-urlencoded")
            .param("logout_token", token("logout+jwt", c -> c.jwtID("retry-1"))))
        .andExpect(status().isOk());
    assertTrue(store.find(target).isEmpty());
    assertTrue(store.find(other).isPresent());
  }

  @Test
  void backchannelWithoutSidEndsEverySessionOfTheSubject() throws Exception {
    String a = session("user-1", "sid-1");
    String b = session("user-1", "sid-2");
    String c = session("user-2", "sid-3");
    mvc.perform(post("/bff/portal-admin/backchannel-logout")
            .contentType("application/x-www-form-urlencoded")
            .param("logout_token", token("logout+jwt", x -> x.claim("sid", null))))
        .andExpect(status().isOk());
    assertTrue(store.find(a).isEmpty());
    assertTrue(store.find(b).isEmpty());
    assertTrue(store.find(c).isPresent());
  }

  @Test
  void invalidLogoutTokensAreRejected() throws Exception {
    Instant now = Instant.now();
    List<String> bad =
        List.of(
            "not-a-jwt",
            token(null, c -> {}),
            token("JWT", c -> {}),
            token("logout+jwt", c -> c.issuer("https://evil.test")),
            token("logout+jwt", c -> c.audience("other")),
            token("logout+jwt", c -> c.audience((String) null)),
            token("logout+jwt", c -> c.issueTime(null)),
            token("logout+jwt", c -> c.issueTime(Date.from(now.plusSeconds(3600)))),
            token("logout+jwt", c -> c.issueTime(Date.from(now.minusSeconds(3600)))),
            token("logout+jwt", c -> c.expirationTime(Date.from(now.minusSeconds(3600)))),
            token("logout+jwt", c -> c.claim("events", null)),
            token("logout+jwt", c -> c.claim("events", Map.of("other", Map.of()))),
            token("logout+jwt", c -> c.claim("nonce", "n")),
            token("logout+jwt", c -> c.jwtID(null)),
            token("logout+jwt", c -> c.jwtID(" ")),
            token("logout+jwt", c -> c.claim("sid", "").subject(null)));
    for (String token : bad) {
      mvc.perform(post("/bff/portal-admin/backchannel-logout")
              .contentType("application/x-www-form-urlencoded").param("logout_token", token))
          .andExpect(status().isBadRequest());
    }
    mvc.perform(post("/bff/portal-admin/backchannel-logout")
            .contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isBadRequest());
    mvc.perform(post("/bff/portal-admin/backchannel-logout")
            .contentType("application/x-www-form-urlencoded")
            .param("logout_token", "x".repeat(16_385)))
        .andExpect(status().isBadRequest());
    mvc.perform(post("/bff/portal-admin/backchannel-logout")
            .contentType("application/x-www-form-urlencoded")
            .param("logout_token", token("logout+jwt", c -> c.expirationTime(null))))
        .andExpect(status().isOk());
  }
}
