package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import es.construk.authserver.bff.*;
import jakarta.servlet.http.Cookie;
import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.util.UriComponentsBuilder;

/** BFF-02 step 3: `/login` and `/callback` with state, nonce, PKCE, iss and session fixation. */
@TestPropertySource(
    properties = {
      "bff.portal-admin.issuer=https://auth.test/auth-server",
      "bff.portal-admin.client-secret=bff-test-only-secret-with-32-characters",
      "bff.portal-admin.origin=https://auth.test"
    })
class BffLoginFlowTest extends SecurityFlowTestSupport {
  static final String ISSUER = "https://auth.test/auth-server";
  static final String DISCOVERY =
      """
      {"issuer":"%1$s","authorization_endpoint":"%1$s/authorize","token_endpoint":"%1$s/token",
       "jwks_uri":"%1$s/jwks","revocation_endpoint":"%1$s/revoke",
       "end_session_endpoint":"%1$s/logout","userinfo_endpoint":"%1$s/userinfo"}"""
          .formatted(ISSUER);

  @MockitoBean BffHttp http;
  @Autowired BffSessionStore store;
  RSAKey key;

  @BeforeAll
  void keys() throws Exception {
    key = new RSAKeyGenerator(2048).keyID("bff-test").generate();
  }

  @BeforeEach
  void op() throws Exception {
    when(http.get(URI.create(ISSUER + "/.well-known/openid-configuration")))
        .thenReturn(new BffHttp.Response(200, DISCOVERY, Map.of()));
    when(http.get(URI.create(ISSUER + "/jwks")))
        .thenReturn(
            new BffHttp.Response(200, new JWKSet(key.toPublicJWK()).toString(), Map.of()));
  }

  record Login(String txCookie, Map<String, String> params) {}

  Login login(String query) throws Exception {
    return login(query, "192.0.2.250");
  }

  Login login(String query, String remoteAddress) throws Exception {
    var result =
        mvc.perform(
                get("/bff/portal-admin/login" + query)
                    .with(
                        request -> {
                          request.setRemoteAddr(remoteAddress);
                          return request;
                        }))
            .andExpect(status().isFound())
            .andReturn();
    String location = result.getResponse().getHeader("Location");
    assertTrue(location.startsWith(ISSUER + "/authorize?"), location);
    var params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
    Map<String, String> single = new HashMap<>();
    params.forEach(
        (k, v) -> single.put(k, java.net.URLDecoder.decode(v.get(0), java.nio.charset.StandardCharsets.UTF_8)));
    String setCookie = result.getResponse().getHeader("Set-Cookie");
    assertTrue(setCookie.contains("SameSite=Lax") && setCookie.contains("HttpOnly"), setCookie);
    return new Login(setCookie.substring(setCookie.indexOf('=') + 1, setCookie.indexOf(';')), single);
  }

  String idToken(Consumer<JWTClaimsSet.Builder> change) throws Exception {
    Instant now = Instant.now();
    var claims =
        new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject("user-1")
            .audience("portal-admin-bff")
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(120)))
            .claim("auth_time", now.getEpochSecond())
            .claim("sid", "sid-1")
            .claim("preferred_username", "alice")
            .claim("amr", List.of("pwd"));
    change.accept(claims);
    var jwt =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
            claims.build());
    jwt.sign(new RSASSASigner(key));
    return jwt.serialize();
  }

  void tokenResponse(String idToken) throws Exception {
    when(http.postForm(eq(URI.create(ISSUER + "/token")), anyString(), anyString()))
        .thenReturn(
            new BffHttp.Response(
                200,
                """
                {"token_type":"Bearer","access_token":"at-1","expires_in":300,
                 "refresh_token":"rt-1","id_token":"%s"}"""
                    .formatted(idToken),
                Map.of()));
  }

  org.springframework.test.web.servlet.ResultActions callback(Login login, String query)
      throws Exception {
    return mvc.perform(
        get("/bff/portal-admin/callback" + query)
            .cookie(new Cookie(BffCookies.TRANSACTION, login.txCookie())));
  }

  @Test
  void loginRedirectsWithPkceStateAndNonceThenTheCallbackCreatesASession() throws Exception {
    Login login = login("?returnTo=/auth-server/portal-admin/users");
    var p = login.params();
    assertEquals("code", p.get("response_type"));
    assertEquals("portal-admin-bff", p.get("client_id"));
    assertEquals(ISSUER + "/bff/portal-admin/callback", p.get("redirect_uri"));
    assertEquals("S256", p.get("code_challenge_method"));
    assertEquals(43, p.get("code_challenge").length());
    assertNull(p.get("prompt"));
    tokenResponse(idToken(c -> c.claim("nonce", p.get("nonce"))));

    var result =
        callback(login, "?code=c1&state=" + p.get("state") + "&iss=" + ISSUER)
            .andExpect(status().isFound())
            .andExpect(header().string("Location", "https://auth.test/auth-server/portal-admin/users"))
            .andReturn();
    var form = org.mockito.ArgumentCaptor.forClass(String.class);
    var auth = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(http).postForm(any(), auth.capture(), form.capture());
    assertTrue(auth.getValue().startsWith("Basic "));
    assertTrue(form.getValue().contains("grant_type=authorization_code&code=c1"));
    assertTrue(form.getValue().contains("code_verifier="));
    String session =
        result.getResponse().getHeaders("Set-Cookie").stream()
            .filter(c -> c.startsWith(BffCookies.SESSION + "="))
            .findFirst()
            .orElseThrow();
    assertTrue(session.contains("SameSite=Strict"), session);
    String rawId = session.substring(session.indexOf('=') + 1, session.indexOf(';'));
    var stored = store.find(rawId).orElseThrow();
    assertEquals("user-1", stored.sub());
    assertEquals("sid-1", stored.sid());
    assertEquals("at-1", stored.tokens().accessToken());

    // The transaction is single use: replaying the callback fails without a new session.
    callback(login, "?code=c1&state=" + p.get("state"))
        .andExpect(header().string("Location", ISSUER + "/portal-admin/login?error=login_failed"));
  }

  @Test
  void displayNamesComeFromUserInfoForTheSameSubjectOnly() throws Exception {
    URI userinfo = URI.create(ISSUER + "/userinfo");
    when(http.getWithBearer(userinfo, "at-1"))
        .thenReturn(
            new BffHttp.Response(
                200, "{\"sub\":\"user-1\",\"preferred_username\":\"cons\",\"name\":\"Cons\"}", Map.of()));
    var stored = loginSession();
    assertEquals("cons", stored.preferredUsername());
    assertEquals("Cons", stored.name());

    // Another subject, an error or an unreachable OP keep the ID token claims and the login.
    when(http.getWithBearer(userinfo, "at-1"))
        .thenReturn(new BffHttp.Response(200, "{\"sub\":\"other\",\"name\":\"Eve\"}", Map.of()));
    stored = loginSession();
    assertEquals("alice", stored.preferredUsername());
    assertNull(stored.name());
    when(http.getWithBearer(userinfo, "at-1")).thenReturn(new BffHttp.Response(500, "", Map.of()));
    assertEquals("alice", loginSession().preferredUsername());
    when(http.getWithBearer(userinfo, "at-1")).thenThrow(new java.io.IOException("down"));
    assertEquals("alice", loginSession().preferredUsername());
  }

  @Test
  void callbackUsesTheClientSessionLimitsFromTheTokenResponse() throws Exception {
    Login login = login("");
    String id = idToken(c -> c.claim("nonce", login.params().get("nonce")));
    when(http.postForm(eq(URI.create(ISSUER + "/token")), anyString(), anyString()))
        .thenReturn(new BffHttp.Response(200, """
            {"token_type":"Bearer","access_token":"at-1","expires_in":300,
             "refresh_token":"rt-1","id_token":"%s",
             "refresh_expires_in":86400,"refresh_idle_timeout":900}
            """.formatted(id), Map.of()));
    var response = callback(login, "?code=c&state=" + login.params().get("state"))
        .andExpect(status().isFound()).andReturn().getResponse();
    String cookie = response.getHeaders("Set-Cookie").stream()
        .filter(c -> c.startsWith(BffCookies.SESSION + "=")).findFirst().orElseThrow();
    String rawId = cookie.substring(cookie.indexOf('=') + 1, cookie.indexOf(';'));
    var session = store.find(rawId).orElseThrow();
    // DA-33: the shorter of the client's profile and the environment cap (8 h / 30 min here).
    assertEquals(28800, java.time.Duration.between(session.createdAt(), session.expiresAt()).getSeconds());
    assertEquals(900L, session.idleTimeoutSeconds());
    mvc.perform(
            org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(
                    "/bff/portal-admin/session")
                .cookie(new jakarta.servlet.http.Cookie(BffCookies.SESSION, rawId)))
        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.limits.idleSeconds").value(900))
        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.limits.idleSource").value("client_profile"))
        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.limits.absoluteSeconds").value(28800))
        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.limits.absoluteSource").value("environment"))
        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.limits.environmentIdleSeconds").value(1800));
  }

  BffSession loginSession() throws Exception {
    Login login = login("");
    var p = login.params();
    tokenResponse(idToken(c -> c.claim("nonce", p.get("nonce"))));
    String session =
        callback(login, "?code=c1&state=" + p.get("state")).andReturn().getResponse()
            .getHeaders("Set-Cookie").stream()
            .filter(c -> c.startsWith(BffCookies.SESSION + "="))
            .findFirst()
            .orElseThrow();
    return store.find(session.substring(session.indexOf('=') + 1, session.indexOf(';'))).orElseThrow();
  }

  @Test
  void tamperedCallbacksAreRejectedWithoutDetail() throws Exception {
    String failure = ISSUER + "/portal-admin/login?error=login_failed";
    List<Consumer<JWTClaimsSet.Builder>> badTokens =
        List.of(
            c -> c.issuer("https://evil.test"),
            c -> c.audience("other-client"),
            c -> c.audience(List.of("portal-admin-bff", "other")),
            c -> c.expirationTime(Date.from(Instant.now().minusSeconds(600))),
            c -> c.claim("nonce", "wrong"));
    for (int i = 0; i < badTokens.size(); i++) {
      var bad = badTokens.get(i);
      Login login = login("", "198.51.100." + (10 + i));
      tokenResponse(idToken(c -> {
        c.claim("nonce", login.params().get("nonce"));
        bad.accept(c);
      }));
      callback(login, "?code=c&state=" + login.params().get("state"))
          .andExpect(header().string("Location", failure))
          .andExpect(header().stringValues("Set-Cookie", org.hamcrest.Matchers.everyItem(
              org.hamcrest.Matchers.not(org.hamcrest.Matchers.startsWith(BffCookies.SESSION + "=x")))));
    }
    Login wrongState = login("", "198.51.100.20");
    callback(wrongState, "?code=c&state=nope").andExpect(header().string("Location", failure));
    Login wrongIss = login("", "198.51.100.21");
    callback(wrongIss, "?code=c&state=" + wrongIss.params().get("state") + "&iss=https://evil.test")
        .andExpect(header().string("Location", failure));
    Login opError = login("", "198.51.100.22");
    callback(opError, "?error=access_denied&state=" + opError.params().get("state"))
        .andExpect(header().string("Location", failure));
    mvc.perform(get("/bff/portal-admin/callback?code=c&state=x"))
        .andExpect(header().string("Location", failure));
  }

  @Test
  void anExistingSessionIsReplacedNotPromoted() throws Exception {
    Instant now = Instant.now();
    String old =
        store.create(
            new BffSession("attacker", null, null, null, List.of(), now,
                new BffSession.Tokens("x", now, null, null), "c", now, now, now.plusSeconds(60)));
    Login login = login("");
    tokenResponse(idToken(c -> c.claim("nonce", login.params().get("nonce"))));
    mvc.perform(
            get("/bff/portal-admin/callback?code=c&state=" + login.params().get("state"))
                .cookie(
                    new Cookie(BffCookies.TRANSACTION, login.txCookie()),
                    new Cookie(BffCookies.SESSION, old)))
        .andExpect(status().isFound());
    assertTrue(store.find(old).isEmpty());
  }

  @Test
  void stepUpRequiresAFreshAuthentication() throws Exception {
    Login login = login("?prompt=login&max_age=0&returnTo=/auth-server/portal-admin/keys");
    assertEquals("login", login.params().get("prompt"));
    assertEquals("0", login.params().get("max_age"));
    tokenResponse(idToken(c -> c.claim("nonce", login.params().get("nonce"))
        .claim("auth_time", Instant.now().minusSeconds(3600).getEpochSecond())));
    callback(login, "?code=c&state=" + login.params().get("state"))
        .andExpect(header().string("Location", ISSUER + "/portal-admin/login?error=login_failed"));
  }

  @Test
  void aKnownAcrClassIsForwardedToTheAuthorizationRequest() throws Exception {
    Login login = login("?acr_values=urn:construk:acr:mfa&returnTo=/auth-server/portal-admin/keys");
    assertEquals("urn:construk:acr:mfa", login.params().get("acr_values"));
  }

  @Test
  void theCallbackRequiresTheRequestedAcrClassOrAStrongerOne() throws Exception {
    String failure = ISSUER + "/portal-admin/login?error=login_failed";
    String keys = "https://auth.test/auth-server/portal-admin/keys";
    Login weaker = login("?acr_values=urn:construk:acr:mfa&returnTo=/auth-server/portal-admin/keys");
    tokenResponse(idToken(c -> c.claim("nonce", weaker.params().get("nonce"))
        .claim("acr", "urn:construk:acr:mfa-email")));
    callback(weaker, "?code=c&state=" + weaker.params().get("state"))
        .andExpect(header().string("Location", failure));
    Login missing = login("?acr_values=urn:construk:acr:mfa-email&returnTo=/auth-server/portal-admin/keys");
    tokenResponse(idToken(c -> c.claim("nonce", missing.params().get("nonce"))));
    callback(missing, "?code=c&state=" + missing.params().get("state"))
        .andExpect(header().string("Location", failure));
    Login stronger = login("?acr_values=urn:construk:acr:mfa-email&returnTo=/auth-server/portal-admin/keys");
    tokenResponse(idToken(c -> c.claim("nonce", stronger.params().get("nonce"))
        .claim("acr", "urn:construk:acr:mfa")));
    callback(stronger, "?code=c&state=" + stronger.params().get("state"))
        .andExpect(header().string("Location", keys));
  }

  @Test
  void loginRejectsUnsafeTargetsAndParameters() throws Exception {
    int source = 10;
    for (String query :
        List.of(
            "?returnTo=https://evil.test/",
            "?returnTo=//evil.test/auth-server/portal-admin/",
            "?returnTo=/auth-server/portal-admin/../token",
            "?returnTo=/auth-server/portal-admin/%2e%2e/token",
            "?returnTo=/auth-server/other",
            "?returnTo=/auth-server/portal-admin\\evil",
            "?prompt=none",
            "?max_age=60",
            "?acr_values=urn:other:gold",
            "?acr_values=urn:construk:acr:mfa%20urn:construk:acr:single")) {
      int sourceIp = source++;
      mvc.perform(
              get("/bff/portal-admin/login" + query)
                  .with(
                      request -> {
                        request.setRemoteAddr("198.51.100." + sourceIp);
                        return request;
                      }))
          .andExpect(status().isBadRequest());
    }
    mvc.perform(
            get("/bff/portal-admin/login?returnTo=/auth-server/portal-admin")
                .with(
                    request -> {
                      request.setRemoteAddr("198.51.100.30");
                      return request;
                    }))
        .andExpect(status().isFound());
  }

  @Test
  void incompleteResponsesAndAnUnreachableOpFailClosed() throws Exception {
    String failure = ISSUER + "/portal-admin/login?error=login_failed";
    Login noCode = login("");
    callback(noCode, "?state=" + noCode.params().get("state"))
        .andExpect(header().string("Location", failure));
    Login noIdToken = login("");
    when(http.postForm(eq(URI.create(ISSUER + "/token")), anyString(), anyString()))
        .thenReturn(
            new BffHttp.Response(
                200, "{\"token_type\":\"Bearer\",\"access_token\":\"a\",\"expires_in\":5}", Map.of()));
    callback(noIdToken, "?code=c&state=" + noIdToken.params().get("state"))
        .andExpect(header().string("Location", failure));
    Login stepUp = login("?prompt=login");
    tokenResponse(idToken(c -> c.claim("nonce", stepUp.params().get("nonce")).claim("auth_time", null)));
    callback(stepUp, "?code=c&state=" + stepUp.params().get("state"))
        .andExpect(header().string("Location", failure));
  }
}
