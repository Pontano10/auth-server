package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.service.MfaService;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

class PreAuthContextTest {
  @Test
  void anInvalidatedRequestSessionHasNoUsableContinuation() {
    var session = new MockHttpSession();
    var flow = PreAuthContext.start(session, request("a", "openid"), "user");
    var selected =
        new MockHttpServletRequest() {
          @Override
          public jakarta.servlet.http.HttpSession getSession(boolean create) {
            return session;
          }
        };
    selected.setParameter("transaction_id", flow.getTransactionId());
    session.invalidate();
    assertNull(PreAuthContext.get(selected));
    assertNull(PreAuthContext.authenticated(selected));
  }

  @Test
  void authenticationEpochComesFromTheVerifiedPrincipalAndSurvivesSecondFactor() {
    var user = new es.construk.authserver.jpa.entity.User();
    user.setUserId("u");
    user.setUsername("user");
    user.setPasswordHash("hash");
    user.setSecurityEpoch(7);
    var principal = new es.construk.authserver.config.SecurityUser(user, List.of());
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    var session = new MockHttpSession();
    AuthenticationEvidence.password(session);
    assertEquals(7, AuthenticationEvidence.get(session).securityEpoch());
    AuthenticationEvidence.secondFactor(session, "otp");
    assertEquals(7, AuthenticationEvidence.get(session).securityEpoch());
  }

  @AfterEach
  void clearAuthentication() {
    SecurityContextHolder.clearContext();
  }

  private AuthorizeRequest request(String client, String scope) {
    return AuthorizeRequest.builder()
        .responseType("code")
        .clientId(client)
        .redirectUri("https://client.test/cb")
        .scope(scope)
        .state("state")
        .nonce("nonce")
        .codeChallenge("a".repeat(43))
        .codeChallengeMethod("S256")
        .build();
  }

  private MockHttpServletRequest select(MockHttpSession session, PreAuthContext flow) {
    var request = new MockHttpServletRequest();
    request.setSession(session);
    request.setParameter("transaction_id", flow.getTransactionId());
    return request;
  }

  @Test
  void concurrentTransactionsKeepTheirConsentAndFactorChallengesSeparate() {
    var session = new MockHttpSession();
    var first = PreAuthContext.start(session, request("a", "openid"), "user");
    var second = PreAuthContext.start(session, request("b", "openid"), "user");
    first.setConsentOk(true);
    first.factorSession(session).setAttribute(MfaService.ATTR_NOTIFICATION, "111111");
    second.factorSession(session).setAttribute(MfaService.ATTR_NOTIFICATION, "222222");
    var selected = select(session, first);
    assertSame(first, PreAuthContext.get(selected));
    assertFalse(second.isConsentOk());
    assertEquals("111111", first.factorSession(session).getAttribute(MfaService.ATTR_NOTIFICATION));
    assertEquals(
        "222222", second.factorSession(session).getAttribute(MfaService.ATTR_NOTIFICATION));
    assertSame(session, FlowSession.lock(first.factorSession(session)));
    assertTrue(first.continuation().contains("transaction_id="));
    PreAuthContext.complete(session, first);
    assertNull(PreAuthContext.get(selected));
    assertEquals(
        "222222", second.factorSession(session).getAttribute(MfaService.ATTR_NOTIFICATION));
    PreAuthContext.clear(session);
    assertNull(second.factorSession(session).getAttribute(MfaService.ATTR_NOTIFICATION));
    PreAuthContext.clear(null);
  }

  @Test
  void onlyAnExplicitSingleExistingTransactionCanBeSelected() {
    assertNull(PreAuthContext.get(new MockHttpServletRequest()));
    var session = new MockHttpSession();
    var flow = PreAuthContext.start(session, request("a", "openid"), null);
    var selected = select(session, flow);
    selected.removeParameter("transaction_id");
    assertNull(PreAuthContext.get(selected));
    for (String invalid : List.of("", "bad", java.util.UUID.randomUUID().toString())) {
      selected.setParameter("transaction_id", invalid);
      assertNull(PreAuthContext.get(selected));
    }
    selected.setParameter("transaction_id", flow.getTransactionId(), flow.getTransactionId());
    assertNull(PreAuthContext.get(selected));
  }

  @Test
  void persistenceIgnoresDetachedRemovedAndInvalidatedFlows() {
    var session = new MockHttpSession();
    var detached = PreAuthContext.start(session, request("a", "openid"), "user");
    ReflectionTestUtils.setField(detached, "ownerSession", null);
    assertDoesNotThrow(() -> detached.setMfaOk(true));

    var removed = PreAuthContext.start(session, request("b", "openid"), "user");
    PreAuthContext.complete(session, removed);
    assertDoesNotThrow(() -> removed.setMfaOk(true));
    assertNull(PreAuthContext.get(select(session, removed)));

    var invalidatedSession = new MockHttpSession();
    var invalidated =
        PreAuthContext.start(invalidatedSession, request("c", "openid"), "user");
    invalidatedSession.invalidate();
    assertDoesNotThrow(() -> invalidated.setMfaOk(true));
  }

  @Test
  void expiredTransactionsClearTheirChallengesAndTheLimitRemainsBounded() {
    var session = new MockHttpSession();
    var expired = PreAuthContext.start(session, request("a", "openid"), "user");
    expired.factorSession(session).setAttribute(MfaService.ATTR_NOTIFICATION, "111111");
    ReflectionTestUtils.setField(expired, "expiresAt", Instant.now().minusSeconds(1));
    assertNull(PreAuthContext.get(select(session, expired)));
    assertNull(expired.factorSession(session).getAttribute(MfaService.ATTR_NOTIFICATION));
    for (int i = 0; i < 10; i++) PreAuthContext.start(session, request("a" + i, "openid"), "user");
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                OAuthJsonException.class,
                () -> PreAuthContext.start(session, request("overflow", "openid"), "user"))
            .getCode());
  }

  @Test
  void retrievingAFlowPreservesStepsAndStartingAnotherFlowNeverInheritsThem() {
    var session = new MockHttpSession();
    var first = PreAuthContext.start(session, request("a", "openid"), "user");
    first.setMfaOk(true);
    first.setConsentOk(true);
    assertSame(first, PreAuthContext.get(select(session, first)));
    assertTrue(first.isMfaOk());
    for (var request :
        List.of(request("a", "openid"), request("a", "openid email"), request("b", "openid"))) {
      var second = PreAuthContext.start(session, request, "user");
      assertNotEquals(first.getTransactionId(), second.getTransactionId());
      assertFalse(second.isMfaOk());
      assertFalse(second.isConsentOk());
    }
  }

  @Test
  void freshCredentialsResetEveryGateAndBindOnlyTheSelectedLogin() {
    var session = new MockHttpSession();
    var first = PreAuthContext.start(session, request("a", "openid"), null);
    var second = PreAuthContext.start(session, request("b", "openid"), null);
    first.requirePassword();
    second.requirePassword();
    first.setMfaOk(true);
    second.setConsentOk(true);
    second.factorSession(session).setAttribute(MfaService.ATTR_NOTIFICATION, "222222");
    first.authenticatedAs(session, "user");
    assertEquals("user", first.getUserId());
    assertNull(second.getUserId());
    assertTrue(second.isPasswordRequired());
    assertFalse(first.isMfaOk());
    assertFalse(second.isConsentOk());
    assertNull(second.factorSession(session).getAttribute(MfaService.ATTR_NOTIFICATION));
    assertTrue(first.isReauthenticated());
    PreAuthContext.requireFreshAuthentication(session);
    assertTrue(first.isPasswordRequired());
    assertFalse(first.isReauthenticated());
  }

  @Test
  void interactiveStepsRequireTheSameAuthenticatedSubjectAndFreshPassword() {
    var session = new MockHttpSession();
    var flow = PreAuthContext.start(session, request("a", "openid"), "user");
    var selected = select(session, flow);
    assertNull(PreAuthContext.authenticated(selected));
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken("other", null, List.of()));
    assertNull(PreAuthContext.authenticated(selected));
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken("user", null, List.of()));
    assertSame(flow, PreAuthContext.authenticated(selected));
    flow.requirePassword();
    assertNull(PreAuthContext.authenticated(selected));
  }
}
