package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.*;
import es.construk.authserver.util.TokenDigests;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.mock.web.MockHttpSession;

class PersistentSessionModelTest extends BrowserSessionTestSupport {
  @Autowired SessionSecurityRepository sessionSecuritySettings;

  @Test
  void authorizeResolvesInactivityPerClientThenApplicationThenGlobal() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String opId = opFor(family(issued));
    String appScope = "app:" + f.client().getApp().getCode();
    String clientScope = "client:" + f.client().getClientId();
    try {
      ageActivity(opId);
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
      var appSetting = new es.construk.authserver.jpa.entity.SessionSecurityEntity(appScope);
      appSetting.setSessionIdleSeconds(60);
      sessionSecuritySettings.saveAndFlush(appSetting);
      ageActivity(opId);
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
      var clientSetting = new es.construk.authserver.jpa.entity.SessionSecurityEntity(clientScope);
      clientSetting.setSessionIdleSeconds(600);
      sessionSecuritySettings.saveAndFlush(clientSetting);
      ageActivity(opId);
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
      sessionSecuritySettings.deleteById(clientScope);
      sessionSecuritySettings.flush();
      ageActivity(opId);
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
      sessionSecuritySettings.deleteById(appScope);
      sessionSecuritySettings.flush();
      ageActivity(opId);
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
    } finally {
      sessionSecuritySettings.deleteById(clientScope);
      sessionSecuritySettings.deleteById(appScope);
    }
  }

  private void ageActivity(String opId) {
    var op = opRecords.findById(opId).orElseThrow();
    op.setLastSeenAt(Instant.now().minusSeconds(120));
    opRecords.saveAndFlush(op);
  }

  @Test
  void authorizeResolvesClientThenApplicationThenGlobalSessionLifetime() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    webCode(f, browser, false);
    var previous = es.construk.authserver.web.AuthenticationEvidence.get(browser);
    assertNotNull(previous);
    browser.setAttribute(
        es.construk.authserver.web.AuthenticationEvidence.class.getName(),
        new es.construk.authserver.web.AuthenticationEvidence(
            Instant.now().minusSeconds(120), previous.methods(), previous.securityEpoch(),
            previous.factorProof(), previous.primaryClientId()));
    String appScope = "app:" + f.client().getApp().getCode();
    String clientScope = "client:" + f.client().getClientId();
    try {
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
      var appSetting = new es.construk.authserver.jpa.entity.SessionSecurityEntity(appScope);
      appSetting.setSessionMaxSeconds(60);
      sessionSecuritySettings.saveAndFlush(appSetting);
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
      var clientSetting = new es.construk.authserver.jpa.entity.SessionSecurityEntity(clientScope);
      clientSetting.setSessionMaxSeconds(600);
      sessionSecuritySettings.saveAndFlush(clientSetting);
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
      sessionSecuritySettings.deleteById(clientScope);
      sessionSecuritySettings.flush();
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
      sessionSecuritySettings.deleteById(appScope);
      sessionSecuritySettings.flush();
      mvc.perform(authorize(f, browser, "none"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
    } finally {
      sessionSecuritySettings.deleteById(clientScope);
      sessionSecuritySettings.deleteById(appScope);
    }
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void familyHasIndependentIdentityAndPreservesOriginalGrantOnRotation(AccessTokenFormat format)
      throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var first = exchange(f);
    String family = family(first);
    assertTrue(tokens.findById(family).isEmpty(), "The serialization root must not be a Token row");
    var initial = families.findById(family).orElseThrow();
    Instant deadline = initial.getRefreshExpiresAt();
    var next =
        tokenService.exchangeRefreshToken(
            null, (String) first.get("refresh_token"), f.client().getClientId(), null, "openid");
    assertEquals(family, family(next));
    assertEquals(
        "openid profile email offline_access",
        jdbc.queryForObject(
            "select g.scopes from oidc_authorization_grant g join oidc_token_family f on"
                + " f.grant_id=g.id where f.id=?",
            String.class,
            family));
    assertEquals(deadline, families.findById(family).orElseThrow().getRefreshExpiresAt());
    assertTrue(families.findById(family).orElseThrow().getVersion() > initial.getVersion());
    sessions.revokeSession(f.user().getUserId(), family);
    assertNotNull(families.findById(family).orElseThrow().getRevokedAt());
    assertFalse(tokenIntrospection.introspect((String) next.get("access_token"), null).active());
    assertThrows(OAuthJsonException.class, () -> refresh(f, next));
  }

  @Test
  void browserPersistsOneBindingPerClientAndDistinctGrants() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    var second = redeem(f, webCode(f, browser, false));
    assertNotEquals(family(first), family(second));
    assertEquals(bindingFor(family(first)), bindingFor(family(second)));
    String op = opFor(family(first));
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from oidc_op_client_binding where op_session_id=?",
            Integer.class,
            op));
    var foreign = fixture(false);
    var sameUser = new Fixture(foreign.client(), f.user(), foreign.code(), foreign.verifier());
    var third = redeem(sameUser, webCode(sameUser, browser, false));
    assertEquals(op, opFor(family(third)));
    assertNotEquals(bindingFor(family(first)), bindingFor(family(third)));
    assertEquals(
        2,
        jdbc.queryForObject(
            "select count(*) from oidc_op_client_binding where op_session_id=?",
            Integer.class,
            op));
  }

  @Test
  void expiredBrowserRequiresAuthenticationButOfflineGrantStillRenews() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    String op = opFor(family(first));
    var expired = opRecords.findById(op).orElseThrow();
    expired.setExpiresAt(Instant.now().minusSeconds(1));
    opRecords.saveAndFlush(expired);
    assertTrue(opRecords.findById(op).orElseThrow().getExpiresAt().isBefore(Instant.now()));
    assertNotNull(refresh(f, first).get("refresh_token"));
    mvc.perform(authorize(f, browser, "none"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
    var newGrant = redeem(f, webCode(f, browser, false));
    assertNotEquals(op, opFor(family(newGrant)));
  }

  @Test
  void logoutClosesPersistedOpWithoutRevokingExistingOfflineGrant() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    String op = opFor(family(first));
    mvc.perform(
            post("/auth-server/logout").contextPath("/auth-server").session(browser).with(csrf()))
        .andExpect(status().isSeeOther());
    assertEquals(
        "LOGOUT",
        jdbc.queryForObject(
            "select revocation_reason from oidc_op_session where id=?", String.class, op));
    assertNotNull(refresh(f, first).get("refresh_token"));
    assertTrue(families.findById(family(first)).orElseThrow().getRevokedAt() == null);
  }

  @Test
  void closedOpRejectsAnUnredeemedCodeWithProtocolError() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    String code = webCode(f, browser, false);
    opSessions.close(browser);
    var error = assertThrows(OAuthJsonException.class, () -> redeem(f, code));
    assertEquals("invalid_grant", error.getCode());
    assertFalse(codes.findById(TokenDigests.digest(code)).orElseThrow().isUsed());
    assertTrue(tokens.findByUser_UserId(f.user().getUserId()).isEmpty());
    mvc.perform(authorize(f, browser, "none"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
  }

  @Test
  void disabledSsoSubjectReceivesAProtocolRedirectAndCannotIssueAnotherCode() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    identities.blockUser(f.user().getUserId());
    mvc.perform(authorize(f, browser, "none"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=access_denied")));
    assertNotNull(families.findById(family(issued)).orElseThrow().getRevokedAt());
  }

  @Test
  void codeIssuanceRechecksTheOpAfterTheBrowserHasPassedEarlierGates() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String op = opFor(family(issued));
    var request =
        es.construk.authserver.data.request.AuthorizeRequest.builder()
            .clientId(f.client().getClientId())
            .redirectUri("https://client.test/cb")
            .responseType("code")
            .scope("openid profile email offline_access")
            .codeChallengeMethod("S256")
            .codeChallenge(
                codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge())
            .build();
    opSessions.close(browser);
    long before = codes.count();
    var error =
        assertThrows(
            es.construk.authserver.exception.OAuthRedirectException.class,
            () ->
                authorization.issueAuthorizationCode(
                    request,
                    f.user().getUserId(),
                    es.construk.authserver.web.AuthenticationEvidence.get(browser),
                    op));
    assertEquals("login_required", error.getCode());
    assertEquals("https://client.test/cb", error.getRedirectUri());
    assertEquals(before, codes.count());
  }

  @Test
  void deletingAClientRemovesItsPersistedStateAndPreservesTheOpSession() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String family = family(issued), op = opFor(family);
    adminApps.deleteClient(f.client().getClientId());
    assertFalse(clients.existsById(f.client().getClientId()));
    assertFalse(families.existsById(family));
    assertEquals(
        0,
        jdbc.queryForObject(
            "select count(*) from oidc_op_client_binding where op_session_id=?",
            Integer.class,
            op));
    assertEquals(
        1,
        jdbc.queryForObject("select count(*) from oidc_op_session where id=?", Integer.class, op));
    assertFalse(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
  }

  @Test
  void uniqueBindingSurvivesConcurrentRequests() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String op = opFor(family(issued));
    var newClient = fixture(false).client();
    var start = new CountDownLatch(1);
    var executor = Executors.newFixedThreadPool(2);
    try {
      Callable<String> bind =
          () -> {
            assertTrue(start.await(5, TimeUnit.SECONDS));
            return opSessions.bind(op, f.user().getUserId(), newClient).getId();
          };
      var a = executor.submit(bind);
      var b = executor.submit(bind);
      start.countDown();
      assertEquals(a.get(120, TimeUnit.SECONDS), b.get(120, TimeUnit.SECONDS));
      assertEquals(
          1,
          jdbc.queryForObject(
              "select count(*) from oidc_op_client_binding where op_session_id=? and client_id=?",
              Integer.class,
              op,
              newClient.getClientId()));
    } finally {
      start.countDown();
      executor.shutdownNow();
    }
  }

  @Test
  void databaseRejectsOrphanCredentialsAndDuplicateBindings() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String op = opFor(family(issued));
    assertThrows(
        DataIntegrityViolationException.class,
        () ->
            jdbc.update(
                "insert into"
                    + " oidc_op_client_binding(id,created_at,version,op_session_id,client_id,last_used_at)"
                    + " values(?,?,0,?,?,?)",
                UUID.randomUUID().toString(),
                Timestamp.from(Instant.now()),
                op,
                f.client().getClientId(),
                Timestamp.from(Instant.now())));
    assertThrows(
        DataIntegrityViolationException.class,
        () ->
            jdbc.update(
                "insert into"
                    + " oidc_token(id,access_token,client_id,user_id,family_id,scopes,token_type,expires_at,revoked,created_at,reuse_detected)"
                    + " values(?,?,?,?,?,'openid','Bearer',?,false,?,false)",
                UUID.randomUUID().toString(),
                TokenDigests.digest(randomCredential()),
                f.client().getClientId(),
                f.user().getUserId(),
                UUID.randomUUID().toString(),
                Timestamp.from(Instant.now().plusSeconds(60)),
                Timestamp.from(Instant.now())));
    assertTrue(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
  }
}
