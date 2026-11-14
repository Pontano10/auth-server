package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class AuthorizationCodeReplayTest extends SecurityFlowTestSupport {
  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void httpReplayRevokesAccessOnlyAuthorizationAndPreservesAnotherGrantForTheSameClient(
      AccessTokenFormat format) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var original = codes.findById(TokenDigests.digest(f.code())).orElseThrow();
    original.setScopes("openid profile");
    codes.save(original);
    var secondCode = new es.construk.authserver.jpa.entity.AuthCode();
    org.springframework.beans.BeanUtils.copyProperties(original, secondCode);
    String rawSecond = randomCredential();
    secondCode.setCode(TokenDigests.digest(rawSecond));
    codes.save(secondCode);
    var first = exchange(f);
    var second = exchange(new Fixture(f.client(), f.user(), rawSecond, f.verifier()));
    assertFalse(first.containsKey("refresh_token"));
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "authorization_code")
                .param("code", f.code())
                .param("redirect_uri", "https://client.test/cb")
                .param("client_id", f.client().getClientId())
                .param("code_verifier", f.verifier()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_grant"))
        .andExpect(header().string("Cache-Control", "no-store"));
    assertFalse(active(first));
    assertTrue(active(second));
  }

  Map<String, Object> refresh(Fixture f, Map<String, Object> issued) {
    return tokenService.exchangeRefreshToken(
        clientAuthorization(f.client(), "client-secret"),
        (String) issued.get("refresh_token"),
        f.client().getClientId(),
        null);
  }

  boolean active(Map<String, Object> issued) {
    return tokenIntrospection.introspect((String) issued.get("access_token"), null).active();
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void replayRevokesTheDerivedFamilyIncludingRotatedTokensAfterCodeExpiry(AccessTokenFormat format)
      throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var initial = exchange(f);
    var rotated = refresh(f, initial);
    var other = fixture(false);
    var unrelated = exchange(other);
    // A consumed code remains replay evidence beyond its redemption lifetime.
    var code = codes.findById(TokenDigests.digest(f.code())).orElseThrow();
    code.setExpiresAt(Instant.EPOCH);
    codes.save(code);
    assertTrue(active(rotated));
    assertEquals(
        "invalid_grant", assertThrows(OAuthJsonException.class, () -> exchange(f)).getCode());
    assertFalse(active(initial));
    assertFalse(active(rotated));
    assertThrows(OAuthJsonException.class, () -> refresh(f, rotated));
    var row =
        tokens
            .findByAccessToken(TokenDigests.digest((String) rotated.get("access_token")))
            .orElseThrow();
    var family = families.findById(row.getFamilyId()).orElseThrow();
    assertEquals("AUTHORIZATION_CODE_REUSE", family.getRevocationReason());
    var revokedAt = family.getRevokedAt();
    assertThrows(OAuthJsonException.class, () -> exchange(f));
    assertEquals(revokedAt, families.findById(row.getFamilyId()).orElseThrow().getRevokedAt());
    assertTrue(active(unrelated));
  }

  @Test
  void invalidClientRedirectAndPkceCannotRevokeIssuedAuthorization() throws Exception {
    var f = fixture(true);
    var issued = exchange(f);
    var other = fixture(true);
    for (var attempt :
        new String[][] {
          {other.client().getClientId(), "client-secret", "https://client.test/cb", f.verifier()},
          {f.client().getClientId(), "wrong-secret", "https://client.test/cb", f.verifier()},
          {f.client().getClientId(), "client-secret", "https://attacker.test/cb", f.verifier()},
          {f.client().getClientId(), "client-secret", "https://client.test/cb", "z".repeat(43)}
        }) {
      Class<? extends RuntimeException> expected =
          "wrong-secret".equals(attempt[1])
              ? OAuthClientAuthException.class
              : OAuthJsonException.class;
      assertThrows(
          expected,
          () ->
              tokenService.exchangeCodeForTokens(
                  basic(attempt[0], attempt[1]),
                  f.code(),
                  attempt[2],
                  attempt[0],
                  null,
                  attempt[3]));
      assertTrue(active(issued));
    }
    assertThrows(OAuthJsonException.class, () -> exchange(f));
    assertFalse(active(issued));
  }

  private String basic(String clientId, String secret) {
    return "Basic "
        + java.util.Base64.getEncoder()
            .encodeToString(
                (clientId + ":" + secret).getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  @Test
  void concurrentRedemptionIssuesOnceAndCommitsReplayRevocation() throws Exception {
    var f = fixture(false);
    var pool = Executors.newFixedThreadPool(2);
    var ready = new CountDownLatch(2);
    var go = new CountDownLatch(1);
    try {
      Callable<Map<String, Object>> redeem =
          () -> {
            ready.countDown();
            assertTrue(go.await(10, TimeUnit.SECONDS));
            try {
              return exchange(f);
            } catch (OAuthJsonException ex) {
              assertEquals("invalid_grant", ex.getCode());
              return null;
            }
          };
      var a = pool.submit(redeem);
      var b = pool.submit(redeem);
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      go.countDown();
      var first = a.get(120, TimeUnit.SECONDS);
      var second = b.get(120, TimeUnit.SECONDS);
      assertNotEquals(first == null, second == null);
      assertEquals(1, tokens.findByUser_UserId(f.user().getUserId()).size());
      assertFalse(active(first != null ? first : second));
    } finally {
      pool.shutdownNow();
    }
  }
}
