package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.Token;
import es.construk.authserver.service.AdminSessionService;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

class SessionLifecycleTest extends SecurityFlowTestSupport {
  @Autowired AdminSessionService sessions;
  @Autowired PlatformTransactionManager transactionManager;
  @Autowired es.construk.authserver.service.SessionSecurityService sessionSecurity;
  @Autowired es.construk.authserver.jpa.repository.SessionSecurityRepository sessionRows;

  Fixture configured(AccessTokenFormat format) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    return f;
  }

  Token stored(Map<String, Object> issued) {
    return tokens
        .findByAccessToken(TokenDigests.digest((String) issued.get("access_token")))
        .orElseThrow();
  }

  Map<String, Object> refresh(Fixture f, Map<String, Object> issued) {
    return tokenService.exchangeRefreshToken(
        null, (String) issued.get("refresh_token"), f.client().getClientId(), null);
  }

  RequestPostProcessor owner(Fixture fixture, String userId, String role) {
    return opaqueToken()
        .attributes(
            a -> {
              a.put("sub", userId);
              a.put("aud", "GLOBAL_ADMIN");
              a.put("client_id", fixture.client().getClientId());
            })
        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_" + role));
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void expiredAccessDoesNotHideRenewableGrant(AccessTokenFormat format) throws Exception {
    var f = configured(format);
    var issued = exchange(f);
    var token = stored(issued);
    token.setExpiresAt(Instant.now().minusSeconds(1));
    tokens.save(token);
    var listed = sessions.sessions(f.user().getUserId(), 0, 100, null).items();
    assertEquals(1, listed.size(), "A valid refresh must remain visible and revocable");
    assertEquals(token.getFamilyId(), listed.getFirst().id());
    assertTrue(listed.getFirst().renewable());
    assertEquals(token.getRefreshExpiresAt(), listed.getFirst().expiresAt());
    assertFalse(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    assertNotNull(refresh(f, issued).get("refresh_token"));
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void rotationKeepsOneStableGrantAndRevocationStopsDescendants(AccessTokenFormat format)
      throws Exception {
    var f = configured(format);
    var first = exchange(f);
    String sessionId = stored(first).getFamilyId();
    Instant createdAt = stored(first).getCreatedAt();
    var next = refresh(f, first);
    var listed = sessions.sessions(f.user().getUserId(), 0, 100, null).items();
    assertEquals(1, listed.size());
    assertEquals(
        sessionId, listed.getFirst().id(), "Rotation must not replace the grant identifier");
    assertEquals(createdAt, listed.getFirst().createdAt());
    mvc.perform(
            post("/admin/user/"
                    + f.user().getUserId()
                    + "/sessions/"
                    + stored(next).getId()
                    + "/revoke")
                .with(owner(f, f.user().getUserId(), "user")))
        .andExpect(status().isNotFound());
    sessions.revokeSession(f.user().getUserId(), sessionId);
    assertFalse(tokenIntrospection.introspect((String) next.get("access_token"), null).active());
    assertThrows(OAuthJsonException.class, () -> refresh(f, next));
    assertTrue(sessions.sessions(f.user().getUserId(), 0, 100, null).items().isEmpty());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void apiRevokesOnlyOwnedGrantAndPreservesAnotherApplication(AccessTokenFormat format)
      throws Exception {
    var f = configured(format);
    var first = exchange(f);
    String sessionId = stored(first).getFamilyId();
    var next = refresh(f, first);
    var other = configured(format);
    var otherCode = codes.findById(TokenDigests.digest(other.code())).orElseThrow();
    otherCode.setUser(f.user());
    codes.save(otherCode);
    var otherIssued = exchange(other);
    String path = "/admin/user/" + f.user().getUserId() + "/sessions";
    mvc.perform(get(path).with(owner(f, f.user().getUserId(), "user")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.items.length()").value(2));
    double refusals = refusals403();
    mvc.perform(
            post(path + "/" + sessionId + "/revoke")
                .with(owner(other, other.user().getUserId(), "admin")))
        .andExpect(status().isForbidden());
    mvc.perform(
            post(path + "/" + stored(otherIssued).getFamilyId() + "/revoke")
                .with(owner(other, other.user().getUserId(), "user")))
        .andExpect(status().isForbidden());
    // ASVS V16.3.2: the cross-application refusals are logged and counted.
    assertEquals(refusals + 2, refusals403());
    assertTrue(tokenIntrospection.introspect((String) next.get("access_token"), null).active());
    mvc.perform(
            post(path + "/" + sessionId + "/revoke")
                .with(owner(f, f.user().getUserId(), "user")))
        .andExpect(status().isOk());
    assertFalse(tokenIntrospection.introspect((String) next.get("access_token"), null).active());
    assertThrows(OAuthJsonException.class, () -> refresh(f, next));
    assertTrue(
        tokenIntrospection.introspect((String) otherIssued.get("access_token"), null).active());
    assertNotNull(refresh(other, otherIssued).get("refresh_token"));
    mvc.perform(get(path).with(owner(f, f.user().getUserId(), "user")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.items.length()").value(1));
    mvc.perform(
            post(path + "/" + sessionId + "/revoke")
                .with(owner(f, f.user().getUserId(), "superadmin")))
        .andExpect(status().isOk());
  }

  @org.junit.jupiter.api.Test
  void theSessionProfileSetsTheLifetimesAndTheApplicationInactivity() throws Exception {
    var f = configured(AccessTokenFormat.OPAQUE);
    String id = f.client().getClientId();
    try {
      // A client from before the profiles keeps its columns.
      var legacy = exchange(f);
      assertEquals(900, ((Number) legacy.get("expires_in")).intValue());
      assertFalse(legacy.containsKey("refresh_expires_in"));
      sessionSecurity.updateClient(
          id,
          new es.construk.authserver.data.request.SessionSecurityUpdateRequest(
              null, null, 7_200, 600, 120, null));
      var f2 = secondCode(f);
      var issued = exchange(f2);
      assertEquals(120, ((Number) issued.get("expires_in")).intValue());
      assertEquals(7200L, ((Number) issued.get("refresh_expires_in")).longValue());
      assertEquals(600L, ((Number) issued.get("refresh_idle_timeout")).longValue());
      var token = stored(issued);
      long lifetime = token.getRefreshExpiresAt().getEpochSecond() - token.getCreatedAt().getEpochSecond();
      assertTrue(Math.abs(lifetime - 7_200) <= 2, "refresh lasts the application session: " + lifetime);
      var renewed = refresh(f2, issued);
      assertNotNull(renewed.get("refresh_token"));
      assertTrue(((Number) renewed.get("refresh_expires_in")).longValue() <= 7200);
      assertEquals(600L, ((Number) renewed.get("refresh_idle_timeout")).longValue());
      // Unused for longer than the application inactivity: renewal is refused.
      var latest = tokens.findByRefreshToken(TokenDigests.digest((String) renewed.get("refresh_token"))).orElseThrow();
      latest.setCreatedAt(Instant.now().minusSeconds(601));
      tokens.save(latest);
      assertThrows(OAuthJsonException.class, () -> refresh(f2, renewed));
    } finally {
      sessionRows.deleteById("client:" + id);
    }
  }

  /** A new authorization code for the same client and person. */
  Fixture secondCode(Fixture f) throws Exception {
    String raw = randomCredential(), verifier = randomCredential();
    var code = new es.construk.authserver.jpa.entity.AuthCode();
    code.setCode(TokenDigests.digest(raw));
    code.setClient(clients.findById(f.client().getClientId()).orElseThrow());
    code.setUser(f.user());
    code.setCodeChallenge(
        java.util.Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                java.security.MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII))));
    code.setCodeChallengeMethod("S256");
    code.setRedirectUri("https://client.test/cb");
    code.setNonce("nonce");
    code.setState("state");
    code.setScopes("openid profile email offline_access");
    code.setExpiresAt(Instant.now().plusSeconds(120));
    codes.save(code);
    return new Fixture(code.getClient(), f.user(), raw, verifier);
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void expiredRefreshDoesNotHideStillUsableAccess(AccessTokenFormat format) throws Exception {
    var f = configured(format);
    var issued = exchange(f);
    var token = stored(issued);
    token.setRefreshExpiresAt(Instant.now().minusSeconds(1));
    tokens.save(token);
    var listed = sessions.sessions(f.user().getUserId(), 0, 100, null).items();
    assertEquals(1, listed.size());
    assertFalse(listed.getFirst().renewable());
    assertEquals(token.getExpiresAt(), listed.getFirst().expiresAt());
    assertTrue(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    assertThrows(OAuthJsonException.class, () -> refresh(f, issued));
    token.setExpiresAt(Instant.now().minusSeconds(1));
    tokens.save(token);
    assertTrue(sessions.sessions(f.user().getUserId(), 0, 100, null).items().isEmpty());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void accessOnlyGrantHasNoRenewalAndCanBeRevoked(AccessTokenFormat format) throws Exception {
    var f = configured(format);
    var code = codes.findById(TokenDigests.digest(f.code())).orElseThrow();
    code.setScopes("openid profile");
    codes.save(code);
    var issued = exchange(f);
    assertFalse(issued.containsKey("refresh_token"));
    var listed = sessions.sessions(f.user().getUserId(), 0, 100, null).items();
    assertEquals(1, listed.size());
    assertFalse(listed.getFirst().renewable());
    assertNull(listed.getFirst().refreshExpiresAt());
    sessions.revokeSession(f.user().getUserId(), listed.getFirst().id());
    assertFalse(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    assertTrue(sessions.sessions(f.user().getUserId(), 0, 100, null).items().isEmpty());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void anotherGrantForTheSameClientSurvives(AccessTokenFormat format) throws Exception {
    var f = configured(format);
    var first = exchange(f);
    var independent = fixture(false);
    var code = codes.findById(TokenDigests.digest(independent.code())).orElseThrow();
    code.setUser(f.user());
    code.setClient(f.client());
    codes.save(code);
    var sameClient = new Fixture(f.client(), f.user(), independent.code(), independent.verifier());
    var independentIssued = exchange(sameClient);
    assertEquals(2, sessions.sessions(f.user().getUserId(), 0, 100, null).items().size());
    sessions.revokeSession(f.user().getUserId(), stored(first).getFamilyId());
    assertThrows(OAuthJsonException.class, () -> refresh(f, first));
    assertNotNull(refresh(sameClient, independentIssued).get("refresh_token"));
    assertEquals(1, sessions.sessions(f.user().getUserId(), 0, 100, null).items().size());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void rotationHoldingFamilyLockCannotEscapeConcurrentRevocation(AccessTokenFormat format)
      throws Exception {
    race(format, true);
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void revocationHoldingFamilyLockPreventsConcurrentRotation(AccessTokenFormat format)
      throws Exception {
    race(format, false);
  }

  void race(AccessTokenFormat format, boolean rotationFirst) throws Exception {
    var f = configured(format);
    var issued = exchange(f);
    String family = stored(issued).getFamilyId();
    var locked = new CountDownLatch(1);
    var release = new CountDownLatch(1);
    var contenderStarted = new CountDownLatch(1);
    var executor = Executors.newFixedThreadPool(2);
    var transaction = new TransactionTemplate(transactionManager);
    transaction.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    try {
      Future<Map<String, Object>> first =
          executor.submit(
              () ->
                  transaction.execute(
                      status -> {
                        assertTrue(users.findByUserIdForUpdate(f.user().getUserId()).isPresent());
                        assertTrue(families.findForUpdate(family).isPresent());
                        Map<String, Object> result = null;
                        if (!rotationFirst) sessions.revokeSession(f.user().getUserId(), family);
                        locked.countDown();
                        await(release);
                        if (rotationFirst) result = refresh(f, issued);
                        return result;
                      }));
      assertTrue(locked.await(10, TimeUnit.SECONDS));
      Future<?> contender =
          executor.submit(
              () -> {
                contenderStarted.countDown();
                if (rotationFirst) sessions.revokeSession(f.user().getUserId(), family);
                else assertThrows(OAuthJsonException.class, () -> refresh(f, issued));
              });
      assertTrue(contenderStarted.await(10, TimeUnit.SECONDS));
      release.countDown();
      var rotated = first.get(120, TimeUnit.SECONDS);
      contender.get(120, TimeUnit.SECONDS);
      if (rotationFirst) {
        assertNotNull(rotated);
        assertFalse(
            tokenIntrospection.introspect((String) rotated.get("access_token"), null).active());
        assertThrows(OAuthJsonException.class, () -> refresh(f, rotated));
      }
      assertTrue(
          tokens.findByUser_UserId(f.user().getUserId()).stream()
              .filter(t -> family.equals(t.getFamilyId()))
              .allMatch(Token::isRevoked));
      assertTrue(sessions.sessions(f.user().getUserId(), 0, 100, null).items().isEmpty());
    } finally {
      release.countDown();
      executor.shutdownNow();
    }
  }

  static void await(CountDownLatch latch) {
    try {
      assertTrue(latch.await(10, TimeUnit.SECONDS));
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new AssertionError(ex);
    }
  }

  private static double refusals403() {
    var c =
        io.micrometer.core.instrument.Metrics.globalRegistry
            .find("auth.security.refusals")
            .tag("status", "403")
            .counter();
    return c == null ? 0 : c.count();
  }
}
