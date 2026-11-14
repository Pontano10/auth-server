package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.exception.*;
import es.construk.authserver.service.AuthorizationRevocationService;
import es.construk.authserver.util.*;
import es.construk.authserver.web.*;
import java.net.URI;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.*;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.UriComponentsBuilder;

class RevocationBarrierTest extends BrowserSessionTestSupport {
  @Autowired AuthorizationRevocationService revocations;
  @Autowired PlatformTransactionManager transactions;

  @Test
  void aNewSubjectCanBeRevokedInsideItsOwnCreationTransaction() {
    String id =
        new TransactionTemplate(transactions)
            .execute(
                status -> {
                  var user = new es.construk.authserver.jpa.entity.User();
                  user.setUsername("new-" + UUID.randomUUID());
                  user.setPasswordHash("fixture-hash");
                  user.setPasswordChangedAt(java.time.Instant.now());
                  users.save(user);
                  identities.blockUser(user.getUserId());
                  return user.getUserId();
                });
    var persisted = users.findById(id).orElseThrow();
    assertFalse(persisted.isEnabled());
    assertEquals(1, persisted.getSecurityEpoch());
  }

  String follow(String location, MockHttpSession browser) throws Exception {
    return mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
        .andExpect(status().isFound())
        .andReturn()
        .getResponse()
        .getRedirectedUrl();
  }

  String approve(String location, MockHttpSession browser) throws Exception {
    return mvc.perform(
            post("/auth-server/consent/decide")
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf())
                .param("decision", "accept")
                .param("transaction_id", transactionId(location)))
        .andExpect(status().isFound())
        .andReturn()
        .getResponse()
        .getRedirectedUrl();
  }

  PreAuthContext flow(String continuation, MockHttpSession browser) {
    var req = new MockHttpServletRequest();
    req.setSession(browser);
    req.setParameter("transaction_id", transactionId(continuation));
    return Objects.requireNonNull(PreAuthContext.get(req));
  }

  void inactive(Fixture f, Map<String, Object> issued) {
    assertFalse(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    if (issued.containsKey("refresh_token"))
      assertThrows(OAuthJsonException.class, () -> refresh(f, issued));
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void withdrawingConsentDiscardsAnApprovedContinuationAndRequiresANewDecision(
      AccessTokenFormat format) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String unusedCode = webCode(f, browser, false);
    String consentPage =
        mvc.perform(authorize(f, browser, "consent")).andReturn().getResponse().getRedirectedUrl();
    String continuation = approve(consentPage, browser);
    var pending = flow(continuation, browser);
    String oldReceipt = pending.getConsentId();
    assertNotNull(oldReceipt);
    var other = fixture(false);
    var otherIssued = redeem(other, webCode(other, browser, false));
    consentService.revokeConsent(f.user().getUserId(), f.client().getClientId());
    inactive(f, issued);
    assertThrows(OAuthJsonException.class, () -> redeem(f, unusedCode));
    var finalGate =
        assertThrows(
            OAuthRedirectException.class,
            () ->
                authorization.issueAuthorizationCode(
                    pending.getReq(),
                    f.user().getUserId(),
                    AuthenticationEvidence.get(browser),
                    opFor(family(issued)),
                    oldReceipt));
    assertEquals("consent_required", finalGate.getCode());
    String consentAgain = follow(continuation, browser);
    assertTrue(consentAgain.contains("/consent?"), consentAgain);
    assertFalse(pending.isConsentOk());
    String accepted = approve(consentAgain, browser);
    assertNotEquals(oldReceipt, pending.getConsentId());
    String code =
        UriComponentsBuilder.fromUriString(follow(accepted, browser))
            .build()
            .getQueryParams()
            .getFirst("code");
    assertNotNull(code);
    assertTrue(
        tokenIntrospection.introspect((String) redeem(f, code).get("access_token"), null).active());
    assertTrue(
        tokenIntrospection.introspect((String) otherIssued.get("access_token"), null).active());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void deviceRevocationClosesBindingsCodesAndOfflineGrantsButPreservesOtherDevices(
      AccessTokenFormat format) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var firstBrowser = new MockHttpSession();
    var secondBrowser = new MockHttpSession();
    var first = redeem(f, webCode(f, firstBrowser, false));
    var second = redeem(f, webCode(f, secondBrowser, false));
    var unbound = exchange(f);
    var other = fixture(false);
    var otherBound = redeem(other, webCode(other, firstBrowser, false));
    String pendingCode = webCode(f, firstBrowser, false);
    String sid = opFor(family(first));
    assertEquals(
        404,
        assertThrows(
                ResponseStatusException.class,
                () -> revocations.revokeOpSession(other.user().getUserId(), sid))
            .getStatusCode()
            .value());
    revocations.revokeOpSession(f.user().getUserId(), sid);
    var original = opRecords.findById(sid).orElseThrow();
    revocations.revokeOpSession(f.user().getUserId(), sid);
    assertEquals(original.getRevokedAt(), opRecords.findById(sid).orElseThrow().getRevokedAt());
    assertEquals("OP_SESSION_REVOKED", original.getRevocationReason());
    assertTrue(
        jdbc.queryForObject(
                "select count(*) from oidc_op_client_binding where op_session_id=? and revoked_at"
                    + " is null",
                Integer.class,
                sid)
            == 0);
    inactive(f, first);
    inactive(other, otherBound);
    assertThrows(OAuthJsonException.class, () -> redeem(f, pendingCode));
    assertTrue(tokenIntrospection.introspect((String) second.get("access_token"), null).active());
    assertTrue(tokenIntrospection.introspect((String) unbound.get("access_token"), null).active());
    assertTrue(
        mvc.perform(authorize(f, firstBrowser, "none"))
            .andReturn()
            .getResponse()
            .getRedirectedUrl()
            .contains("error=login_required"));
    assertNotNull(webCode(f, secondBrowser, false));
    var fresh = redeem(f, webCode(f, firstBrowser, true));
    assertNotEquals(sid, opFor(family(fresh)));
    assertTrue(tokenIntrospection.introspect((String) fresh.get("access_token"), null).active());
  }

  @Test
  void globalRevocationClosesEstablishedAndNotYetPersistedBrowserAuthentication() throws Exception {
    var f = fixture(false);
    var established = new MockHttpSession();
    var beforeOpCreation = new MockHttpSession();
    var issued = redeem(f, webCode(f, established, false));
    var preRevocationPrincipal =
        new es.construk.authserver.config.SecurityUser(
            users.findById(f.user().getUserId()).orElseThrow(), List.of());
    String pendingCode = webCode(f, established, false);
    String pendingLogin = beginLogin(f, beforeOpCreation);
    String continuation =
        mvc.perform(loginFor(f, beforeOpCreation, pendingLogin))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertEquals(0, AuthenticationEvidence.get(beforeOpCreation).securityEpoch());
    revocations.revokeAllSessions(f.user().getUserId());
    var latePasswordResult = new MockHttpSession();
    AuthenticationEvidence.password(latePasswordResult, preRevocationPrincipal.getSecurityEpoch());
    assertNull(
        opSessions.current(
            latePasswordResult,
            f.user().getUserId(),
            AuthenticationEvidence.get(latePasswordResult)),
        "An authentication completion time after revocation cannot upgrade the credential snapshot"
            + " epoch");
    assertEquals(1, users.findById(f.user().getUserId()).orElseThrow().getSecurityEpoch());
    inactive(f, issued);
    assertThrows(OAuthJsonException.class, () -> redeem(f, pendingCode));
    for (var browser : List.of(established, beforeOpCreation))
      assertTrue(
          mvc.perform(authorize(f, browser, "none"))
              .andReturn()
              .getResponse()
              .getRedirectedUrl()
              .contains("error=login_required"));
    assertTrue(follow(continuation, beforeOpCreation).contains("login.html"));
    var fresh = redeem(f, webCode(f, beforeOpCreation, true));
    assertEquals(1, AuthenticationEvidence.get(beforeOpCreation).securityEpoch());
    assertEquals(
        1,
        jdbc.queryForObject(
            "select g.security_epoch from oidc_authorization_grant g join oidc_token_family f on"
                + " f.grant_id=g.id where f.id=?",
            Long.class,
            family(fresh)));
    assertTrue(tokenIntrospection.introspect((String) fresh.get("access_token"), null).active());
    revocations.revokeAllSessions("missing");
    revocations.revokeConsent("missing", f.client().getClientId());
    assertThrows(
        ResponseStatusException.class, () -> revocations.revokeOpSession("missing", "missing"));
  }

  @Test
  void blockAndUnblockCannotRestorePriorSsoOrLetAPendingConsentRecreateAuthorization()
      throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String consent =
        mvc.perform(authorize(f, browser, "consent")).andReturn().getResponse().getRedirectedUrl();
    identities.blockUser(f.user().getUserId());
    assertFalse(users.findById(f.user().getUserId()).orElseThrow().isEnabled());
    identities.unblockUser(f.user().getUserId());
    inactive(f, issued);
    assertTrue(approve(consent, browser).contains("error=login_required"));
    assertTrue(
        mvc.perform(authorize(f, browser, "none"))
            .andReturn()
            .getResponse()
            .getRedirectedUrl()
            .contains("error=login_required"));
    assertNotNull(webCode(f, browser, true));
  }

  static Stream<Arguments> issuanceOrders() {
    return Stream.of(AccessTokenFormat.OPAQUE, AccessTokenFormat.JWT)
        .flatMap(
            format ->
                Stream.of("CONSENT", "DEVICE", "GLOBAL")
                    .flatMap(
                        scope ->
                            Stream.of(true, false)
                                .map(first -> Arguments.of(format, scope, first))));
  }

  void revoke(String scope, Fixture f, String sid) {
    switch (scope) {
      case "CONSENT" ->
          consentService.revokeConsent(f.user().getUserId(), f.client().getClientId());
      case "DEVICE" -> revocations.revokeOpSession(f.user().getUserId(), sid);
      case "GLOBAL" -> revocations.revokeAllSessions(f.user().getUserId());
      default -> throw new AssertionError(scope);
    }
  }

  @ParameterizedTest
  @MethodSource("issuanceOrders")
  void issuanceAndRevocationShareTheSubjectGate(
      AccessTokenFormat format, String scope, boolean revokeFirst) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String sid = opFor(family(issued));
    String location =
        mvc.perform(authorize(f, browser, "consent")).andReturn().getResponse().getRedirectedUrl();
    var pending = flow(approve(location, browser), browser);
    var evidence = AuthenticationEvidence.get(browser);
    var locked = new CountDownLatch(1);
    var contenderReady = new CountDownLatch(1);
    var release = new CountDownLatch(1);
    var executor = Executors.newFixedThreadPool(2);
    var tx = new TransactionTemplate(transactions);
    tx.setIsolationLevel(
        org.springframework.transaction.TransactionDefinition.ISOLATION_READ_COMMITTED);
    try {
      var first =
          executor.submit(
              () ->
                  tx.execute(
                      status -> {
                        users.findByUserIdForUpdate(f.user().getUserId()).orElseThrow();
                        String code = null;
                        if (revokeFirst) revoke(scope, f, sid);
                        else
                          code =
                              authorization.issueAuthorizationCode(
                                  pending.getReq(),
                                  f.user().getUserId(),
                                  evidence,
                                  sid,
                                  pending.getConsentId());
                        locked.countDown();
                        SessionLifecycleTest.await(release);
                        return code;
                      }));
      assertTrue(locked.await(10, TimeUnit.SECONDS));
      var contender =
          executor.submit(
              () -> {
                if (revokeFirst) {
                  var error =
                      assertThrows(
                          OAuthRedirectException.class,
                          () ->
                              tx.execute(
                                  status -> {
                                    users.findById(f.user().getUserId()).orElseThrow();
                                    opRecords.findById(sid).orElseThrow();
                                    contenderReady.countDown();
                                    return authorization.issueAuthorizationCode(
                                        pending.getReq(),
                                        f.user().getUserId(),
                                        evidence,
                                        sid,
                                        pending.getConsentId());
                                  }));
                  assertEquals(
                      "CONSENT".equals(scope) ? "consent_required" : "login_required",
                      error.getCode());
                } else {
                  contenderReady.countDown();
                  revoke(scope, f, sid);
                }
              });
      assertTrue(contenderReady.await(10, TimeUnit.SECONDS));
      release.countDown();
      String code = first.get(120, TimeUnit.SECONDS);
      contender.get(120, TimeUnit.SECONDS);
      if (!revokeFirst) assertThrows(OAuthJsonException.class, () -> redeem(f, code));
      inactive(f, issued);
    } finally {
      release.countDown();
      executor.shutdownNow();
    }
  }

  @Test
  void aStalePersistenceContextCannotCreateAnOpAfterGlobalRevocation() throws Exception {
    var f = fixture(false);
    var evidence = new AuthenticationEvidence(java.time.Instant.now(), List.of("pwd"), 0);
    var tx = new TransactionTemplate(transactions);
    var cached = new CountDownLatch(1);
    var committed = new CountDownLatch(1);
    var executor = Executors.newSingleThreadExecutor();
    try {
      var stale =
          executor.submit(
              () ->
                  tx.execute(
                      status -> {
                        assertEquals(
                            0,
                            users.findById(f.user().getUserId()).orElseThrow().getSecurityEpoch());
                        cached.countDown();
                        SessionLifecycleTest.await(committed);
                        return opSessions.current(
                            new MockHttpSession(), f.user().getUserId(), evidence);
                      }));
      assertTrue(cached.await(10, TimeUnit.SECONDS));
      revocations.revokeAllSessions(f.user().getUserId());
      committed.countDown();
      assertNull(stale.get(120, TimeUnit.SECONDS));
      assertTrue(opRecords.findIdsForUser(f.user().getUserId()).isEmpty());
    } finally {
      committed.countDown();
      executor.shutdownNow();
    }
  }

  @Test
  void passwordChangePreservesItsOwnMutationAndRevokesEveryPriorAuthentication() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    assertTrue(
        userService.changePassword(
            f.user().getUserId(),
            f.client().getClientId(),
            "TestPassword123!",
            "UpdatedPassword456!"));
    var user = users.findById(f.user().getUserId()).orElseThrow();
    assertEquals(1, user.getSecurityEpoch());
    assertTrue(passwords.matches("UpdatedPassword456!", user.getPasswordHash()));
    inactive(f, issued);
    assertNull(opSessions.current(browser, user.getUserId(), AuthenticationEvidence.get(browser)));
    assertEquals(
        "CREDENTIAL_CHANGE",
        opRecords.findById(opFor(family(issued))).orElseThrow().getRevocationReason());
  }

  @Test
  void deviceRevocationIncludesAnAccessOnlyGrant() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    redeem(f, webCode(f, browser, false));
    String location =
        mvc.perform(
                authorize(f, browser, null)
                    .with(
                        request -> {
                          request.setParameter("scope", "openid");
                          return request;
                        }))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String code =
        UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
    assertNotNull(code, location);
    var issued = redeem(f, code);
    assertFalse(issued.containsKey("refresh_token"));
    revocations.revokeOpSession(f.user().getUserId(), opFor(family(issued)));
    inactive(f, issued);
  }

  @ParameterizedTest
  @CsvSource({"OPAQUE,true", "OPAQUE,false", "JWT,true", "JWT,false"})
  void tokenExchangeAndGlobalRevocationCannotLeaveAnUnboundGrantAlive(
      AccessTokenFormat format, boolean revokeFirst) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var locked = new CountDownLatch(1);
    var ready = new CountDownLatch(1);
    var release = new CountDownLatch(1);
    var executor = Executors.newFixedThreadPool(2);
    var tx = new TransactionTemplate(transactions);
    tx.setIsolationLevel(
        org.springframework.transaction.TransactionDefinition.ISOLATION_READ_COMMITTED);
    try {
      var first =
          executor.submit(
              () ->
                  tx.execute(
                      status -> {
                        users.findByUserIdForUpdate(f.user().getUserId()).orElseThrow();
                        Map<String, Object> issued = null;
                        if (revokeFirst) revocations.revokeAllSessions(f.user().getUserId());
                        else issued = exchange(f);
                        locked.countDown();
                        SessionLifecycleTest.await(release);
                        return issued;
                      }));
      assertTrue(locked.await(10, TimeUnit.SECONDS));
      var contender =
          executor.submit(
              () -> {
                ready.countDown();
                if (revokeFirst) assertThrows(OAuthJsonException.class, () -> exchange(f));
                else revocations.revokeAllSessions(f.user().getUserId());
              });
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      release.countDown();
      var issued = first.get(120, TimeUnit.SECONDS);
      contender.get(120, TimeUnit.SECONDS);
      if (!revokeFirst) inactive(f, issued);
      assertTrue(sessions.sessions(f.user().getUserId(), 0, 100, null).items().isEmpty());
    } finally {
      release.countDown();
      executor.shutdownNow();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"CONSENT", "GLOBAL"})
  void incompatibleSnapshotRevocationRollsBackAndCanBeRetriedAfterTheCallerEnds(String scope)
      throws Exception {
    var f = fixture(false);
    var cached = new CountDownLatch(1);
    var minted = new CountDownLatch(1);
    var executor = Executors.newSingleThreadExecutor();
    var tx = new TransactionTemplate(transactions);
    tx.setIsolationLevel(
        org.springframework.transaction.TransactionDefinition.ISOLATION_REPEATABLE_READ);
    try {
      var revoking =
          executor.submit(
              () -> {
                var error =
                    assertThrows(
                        OAuthJsonException.class,
                        () ->
                            tx.execute(
                                status -> {
                                  assertTrue(
                                      tokens.findByUser_UserId(f.user().getUserId()).isEmpty());
                                  assertTrue(
                                      opRecords.findIdsForUser(f.user().getUserId()).isEmpty());
                                  cached.countDown();
                                  SessionLifecycleTest.await(minted);
                                  if ("GLOBAL".equals(scope))
                                    revocations.revokeAllSessions(f.user().getUserId());
                                  else
                                    consentService.revokeConsent(
                                        f.user().getUserId(), f.client().getClientId());
                                  return null;
                                }));
                assertEquals("temporarily_unavailable", error.getCode());
              });
      assertTrue(cached.await(10, TimeUnit.SECONDS));
      var issued = redeem(f, webCode(f, new MockHttpSession(), false));
      String sid = opFor(family(issued));
      minted.countDown();
      revoking.get(120, TimeUnit.SECONDS);
      assertTrue(
          tokenIntrospection.introspect((String) issued.get("access_token"), null).active(),
          "A rejected revocation must not leave a partially committed operation");
      assertNull(families.findById(family(issued)).orElseThrow().getRevokedAt());
      assertNull(opRecords.findById(sid).orElseThrow().getRevokedAt());
      assertTrue(
          consents
              .findByUserUserIdAndClientClientId(f.user().getUserId(), f.client().getClientId())
              .isPresent());
      if ("GLOBAL".equals(scope)) revocations.revokeAllSessions(f.user().getUserId());
      else consentService.revokeConsent(f.user().getUserId(), f.client().getClientId());
      inactive(f, issued);
      assertNotNull(families.findById(family(issued)).orElseThrow().getRevokedAt());
      if ("GLOBAL".equals(scope))
        assertNotNull(opRecords.findById(sid).orElseThrow().getRevokedAt());
      else
        assertTrue(
            consents
                .findByUserUserIdAndClientClientId(f.user().getUserId(), f.client().getClientId())
                .isEmpty());
    } finally {
      minted.countDown();
      executor.shutdownNow();
    }
  }
}
