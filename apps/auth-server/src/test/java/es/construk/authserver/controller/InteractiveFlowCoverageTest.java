package es.construk.authserver.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.exception.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.*;
import es.construk.authserver.service.*;
import es.construk.authserver.web.PreAuthContext;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.web.server.ResponseStatusException;

class InteractiveFlowCoverageTest {
  final AccountSecurityService security = mock(AccountSecurityService.class);
  final SecurityPolicyService policies = mock(SecurityPolicyService.class);
  final MfaPolicyService mfaPolicy = mock(MfaPolicyService.class);
  final MfaService mfa = mock(MfaService.class);
  final AuthLoginEventService events = mock(AuthLoginEventService.class);
  final FactorRecoveryService recovery = mock(FactorRecoveryService.class);
  final MfaController controller =
      new MfaController(
          mfa,
          org.mockito.Mockito.mock(es.construk.authserver.service.PasskeyService.class),
          recovery,
          security,
          policies,
          mfaPolicy,
          events);
  final String scope = "openid profile email offline_access custom";

  @org.junit.jupiter.api.AfterEach
  void clearAuthentication() {
    org.springframework.security.core.context.SecurityContextHolder.clearContext();
  }

  MockHttpServletRequest flow() {
    var request = new MockHttpServletRequest();
    var context =
        PreAuthContext.start(
            request.getSession(),
            AuthorizeRequest.builder()
                .responseType("code")
                .clientId("client")
                .redirectUri("https://client.test/cb")
                .scope(scope)
                .state("state")
                .codeChallenge("challenge")
                .codeChallengeMethod("S256")
                .build(),
            "user");
    request.setParameter("transaction_id", context.getTransactionId());
    org.springframework.security.core.context.SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken("user", null, List.of()));
    return request;
  }

  @Test
  void mfaRoutesHandleMissingContextLocksOptionalMfaAndExistingChallenges() {
    var empty = new MockHttpServletRequest();
    assertEquals("redirect:/login.html", controller.mfaPage(empty));
    assertEquals(401, controller.status(empty).getStatusCode().value());
    assertEquals(401, controller.resend(empty).getStatusCode().value());
    assertEquals("redirect:/login.html?error=session", controller.verify("code", empty));
    assertEquals("redirect:/login.html?error=session", controller.cancel(empty));
    var r = flow();
    for (String contact : Arrays.asList(null, "security@example.test")) {
      when(policies.forClient("client"))
          .thenReturn(new SecurityPolicy(5, 5, 5, 180, 15, 15, contact));
      assertTrue(controller.mfaPage(r).contains("&locked="));
    }
    assertEquals(429, controller.resend(r).getStatusCode().value());
    assertEquals("redirect:" + PreAuthContext.get(r).page("mfa"), controller.verify("code", r));
    when(security.isMfaAllowed("user", "client")).thenReturn(true);
    assertTrue(controller.mfaPage(r).startsWith("redirect:/authorize"));
    assertTrue(PreAuthContext.get(r).isMfaOk());
    when(mfaPolicy.isMfaRequired("user", "client", false)).thenReturn(true);
    when(mfaPolicy.methodFor(eq("user"), eq("client"), eq(false), eq(false), nullable(String.class), anyCollection(), eq(false))).thenReturn(MfaMethod.NONE);
    assertTrue(controller.mfaPage(r).startsWith("redirect:/authorize"));
    when(mfaPolicy.methodFor(eq("user"), eq("client"), eq(false), eq(false), nullable(String.class), anyCollection(), eq(false))).thenReturn(MfaMethod.EMAIL_CODE);
    when(mfaPolicy.getEmail("user")).thenReturn("alice@example.test");
    assertEquals("forward:/mfa.html", controller.mfaPage(r));
    // ASVS 6.3.6: no mailed code here and nothing stronger enrolled: the page explains it.
    when(mfaPolicy.methodFor(eq("user"), eq("client"), eq(false), eq(false), nullable(String.class), anyCollection(), eq(false)))
        .thenThrow(new MfaPolicyService.StrongFactorRequiredException())
        .thenReturn(MfaMethod.EMAIL_CODE);
    assertTrue(controller.mfaPage(r).endsWith("&nofactor=1"));
    assertEquals(204, controller.status(r).getStatusCode().value());
    var challenge = new MfaService.MfaChallenge(MfaMethod.EMAIL_CODE, "a***", null, 123L);
    when(mfa.currentChallenge(any(jakarta.servlet.http.HttpSession.class))).thenReturn(challenge);
    assertEquals(200, controller.status(r).getStatusCode().value());
    assertEquals("forward:/mfa.html", controller.mfaPage(r));
    when(mfa.startChallenge(
            any(jakarta.servlet.http.HttpSession.class),
            eq(MfaMethod.EMAIL_CODE),
            eq("alice@example.test"),
            eq("user")))
        .thenReturn(challenge);
    assertEquals(challenge, controller.resend(r).getBody());
    assertEquals(
        "redirect:" + PreAuthContext.get(r).page("mfa") + "&error=invalid_code",
        controller.verify("wrong", r));
    verify(security).onMfaFailure(eq("user"), eq("client"), any(), any());
    when(mfa.verify(any(jakarta.servlet.http.HttpSession.class), eq("correct"), eq("user")))
        .thenReturn(true);
    assertTrue(controller.verify("correct", r).startsWith("redirect:/authorize"));
    verify(security).onMfaSuccess(eq("user"), eq("client"), any(), any());
    var cancelledSession = (MockHttpSession) r.getSession(false);
    assertThrows(OAuthRedirectException.class, () -> controller.cancel(r));
    assertFalse(cancelledSession.isInvalid());
    assertNull(PreAuthContext.get(r));
  }

  @Test
  void recoveryChecksSessionQueryLockAndProofBeforeMfaEvidence() {
    var empty = new MockHttpServletRequest();
    assertEquals("redirect:/login.html?error=session", controller.recovery("secret", empty));
    empty.getSession();
    assertEquals("redirect:/login.html?error=session", controller.recovery("secret", empty));
    var r = flow();
    var ctx = PreAuthContext.get(r);
    when(mfaPolicy.plan("user", "client"))
        .thenReturn(
            new MfaPolicyService.Plan(
                true,
                1,
                1,
                List.of(es.construk.authserver.security.MfaFactor.TOTP),
                List.of(),
                List.of()));
    assertTrue(controller.recovery("secret", r).contains("invalid_recovery_code"));
    when(security.isMfaAllowed("user", "client")).thenReturn(true);
    r.setQueryString("code=secret");
    assertTrue(controller.recovery("secret", r).contains("invalid_recovery_code"));
    r.setQueryString(null);
    assertTrue(controller.recovery("secret", r).contains("invalid_recovery_code"));
    when(recovery.consume("user", "secret")).thenReturn(true);
    assertTrue(controller.recovery("secret", r).startsWith("redirect:/authorize"));
    assertTrue(ctx.isMfaOk());
    verify(mfa).clear(any());
  }

  @Test
  void consentListsClaimsAndAcceptsOnlyExplicitDecisions() {
    var consents = mock(ConsentService.class);
    var users = mock(UserRepository.class);
    var clients = mock(ClientRepository.class);
    var c = new ConsentController(consents);
    when(consents.accept(eq("user"), eq("client"), eq(scope), isNull(), any()))
        .thenReturn("consent-id");
    var empty = new MockHttpServletRequest();
    assertEquals("redirect:/login.html", c.consentPage(empty, new HashMap<>()));
    assertThrows(ResponseStatusException.class, () -> c.consentStatus(empty));
    assertEquals("redirect:/login.html?error=session", c.decide("accept", empty));
    var r = flow();
    Map<String, Object> model = new HashMap<>();
    assertEquals("forward:/consent.html", c.consentPage(r, model));
    assertEquals(List.of("profile", "email", "offline_access", "custom"), model.get("scopes"));
    assertEquals(model.get("claimsByScope"), c.consentStatus(r).get("claimsByScope"));
    assertThrows(ResponseStatusException.class, () -> c.decide("other", r));
    assertTrue(c.decide("accept", r).startsWith("redirect:/authorize"));
    assertTrue(PreAuthContext.get(r).isConsentOk());
    assertThrows(OAuthRedirectException.class, () -> c.decide("deny", r));
    assertNull(PreAuthContext.get(r));
  }

  @Test
  void passwordChangesHandleInvalidOldPasswordPolicyAndClearAuthentication() {
    var users = mock(UserService.class);
    var c = new PasswordController(users);
    var r = new MockHttpServletRequest();
    var response = new MockHttpServletResponse();
    var auth = new UsernamePasswordAuthenticationToken("user", null, List.of());
    assertEquals("redirect:/login.html?error=session", c.change("old", "new", r, response, auth));

    r = flow();
    var ctx = PreAuthContext.get(r);
    assertEquals(
        "redirect:" + ctx.page("password.html") + "&error=bad_old_pwd",
        c.change("old", "new", r, response, auth));
    when(users.changePassword("user", "client", "old", "new"))
        .thenThrow(new PasswordReuseNotAllowedException());
    assertEquals(
        "redirect:" + ctx.page("password.html") + "&error=policy",
        c.change("old", "new", r, response, auth));
    doThrow(new ResponseStatusException(HttpStatus.BAD_REQUEST))
        .when(users)
        .changePassword("user", "client", "old", "new");
    assertEquals(
        "redirect:" + ctx.page("password.html") + "&error=policy",
        c.change("old", "new", r, response, auth));
    doReturn(true).when(users).changePassword("user", "client", "old", "new");
    assertEquals(
        "redirect:" + ctx.page("login.html") + "&changed",
        c.change("old", "new", r, response, auth));
    assertTrue(ctx.isPasswordRequired());
    assertNotNull(r.getSession(false));
    assertNull(
        org.springframework.security.core.context.SecurityContextHolder.getContext()
            .getAuthentication());
  }

  @Test
  void authorizationRequiresEveryGateAndSupportsNonInteractiveRequests() {
    var authorization = mock(AuthorizationService.class);
    var consent = mock(ConsentService.class);
    var tokens = mock(TokenService.class);
    var opSessions = mock(OpSessionManager.class);
    var passkeys = mock(PasskeyService.class);
    var sessionSecurity = mock(es.construk.authserver.service.SessionSecurityService.class);
    var pushedRequests = ordinaryPushedRequests();
    when(passkeys.satisfies(any(), any(), any(), notNull())).thenReturn(true);
    when(opSessions.current(any(), any(), any())).thenReturn("op-session");
    var c =
        new AuthController(
            mock(DiscoveryService.class),
            pushedRequests,
            authorization,
            tokens,
            consent,
            mfaPolicy,
            events,
            security,
            opSessions,
            passkeys,
            sessionSecurity);
    when(authorization.getLoggedUserIdOrThrow()).thenReturn("user");
    when(authorization.issueAuthorizationCode(any(), eq("user"), any(), eq("op-session"), any(), any()))
        .thenReturn("issued-code");
    for (boolean pwd : new boolean[] {false, true})
      for (boolean mfaAllowed : new boolean[] {false, true}) {
        when(security.isPwdAllowed("user", "client")).thenReturn(pwd);
        when(security.isMfaAllowed("user", "client")).thenReturn(mfaAllowed);
        if (!pwd || !mfaAllowed)
          assertThrows(
              OAuthRedirectException.class, () -> authorize(c, new MockHttpServletRequest(), null));
      }
    doThrow(new PasswordExpiredException())
        .when(security)
        .enforcePasswordAgeOrThrow("user", "client");
    assertThrows(
        OAuthRedirectException.class, () -> authorize(c, new MockHttpServletRequest(), "none"));
    assertTrue(
        authorize(c, new MockHttpServletRequest(), null)
            .getHeaders()
            .getLocation()
            .toString()
            .contains("password.html?transaction_id="));
    doNothing().when(security).enforcePasswordAgeOrThrow("user", "client");
    for (boolean needMfa : new boolean[] {false, true})
      for (boolean needConsent : new boolean[] {false, true})
        for (String prompt : Arrays.asList(null, "none", "consent")) {
          when(mfaPolicy.isMfaRequired("user", "client", false)).thenReturn(needMfa);
          when(consent.isConsentSatisfied("user", "client", scope)).thenReturn(!needConsent);
          String location =
              authorize(c, new MockHttpServletRequest(), prompt)
                  .getHeaders()
                  .getLocation()
                  .toString();
          boolean consentNeeded = needConsent || "consent".equals(prompt);
          if ("none".equals(prompt) && (needMfa || consentNeeded))
            assertTrue(
                location.contains(consentNeeded ? "consent_required" : "interaction_required"));
          else if (needMfa) assertTrue(location.startsWith("/mfa"));
          else if (consentNeeded) assertTrue(location.startsWith("/consent"));
          else assertTrue(location.contains("code=issued-code"));
        }
    when(mfaPolicy.isMfaRequired("user", "client", false)).thenReturn(false);
    when(mfaPolicy.isMfaRequired("user", "client", true)).thenReturn(true);
    when(consent.isConsentSatisfied("user", "client", scope)).thenReturn(true);
    when(events.requireRiskStepUp(eq("user"), any(), any())).thenReturn(true);
    when(mfaPolicy.canStepUp("user", "client", false)).thenReturn(true);
    assertTrue(
        authorize(c, new MockHttpServletRequest(), null)
            .getHeaders()
            .getLocation()
            .toString()
            .startsWith("/mfa"),
        "an unusual sign-in asks for a second factor even where policy does not");
    when(events.requireRiskStepUp(eq("user"), any(), any())).thenReturn(false);
    var r = flow();
    PreAuthContext.get(r).setMfaOk(true);
    PreAuthContext.get(r).setConsentOk(true);
    when(consent.isCurrentReceipt(eq("user"), eq("client"), eq(scope), any())).thenReturn(true);
    when(mfaPolicy.isMfaRequired("user", "client", false)).thenReturn(true);
    when(consent.isConsentSatisfied("user", "client", scope)).thenReturn(false);
    assertTrue(
        authorize(c, r, null).getHeaders().getLocation().toString().contains("code=issued-code"));
    when(sessionSecurity.exceeded(eq("client"), any(), any(), any())).thenReturn(true);
    assertTrue(
        authorize(c, new MockHttpServletRequest(), null)
            .getHeaders()
            .getLocation()
            .toString()
            .contains("login.html?transaction_id="));
    assertThrows(
        OAuthRedirectException.class, () -> authorize(c, new MockHttpServletRequest(), "none"));
    assertThrows(OAuthJsonException.class, () -> c.unsupportedGrant("unknown"));
  }

  org.springframework.http.ResponseEntity<Void> authorize(
      AuthController c, MockHttpServletRequest r, String prompt) {
    org.springframework.security.core.context.SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken("user", null, List.of()));

    r.setParameter("response_type", "code");
    r.setParameter("client_id", "client");
    r.setParameter("redirect_uri", "https://client.test/cb");
    r.setParameter("scope", scope);
    r.setParameter("state", "state");
    r.setParameter("code_challenge", "challenge");
    r.setParameter("code_challenge_method", "S256");
    if (prompt != null) r.setParameter("prompt", prompt);
    return c.authorizeGet(r);
  }

  @Test
  void logoutRejectsUnregisteredRedirectsAndOverlongState() {
    var clients = mock(ClientRepository.class);
    var c =
        new LogoutController(
            clients,
            mock(AuthorizationRevocationService.class),
            mock(es.construk.authserver.service.PairwiseSubjectService.class));
    var r = new MockHttpServletRequest();
    var response = new MockHttpServletResponse();
    r.setAttribute(
        org.springframework.security.web.csrf.CsrfToken.class.getName(),
        new DefaultCsrfToken("X-CSRF", "_csrf", "token"));
    assertEquals(
        400, c.confirmation("client", "javascript:alert(1)", null, r).getStatusCode().value());
    assertEquals(
        400,
        c.logout("client", "https://unregistered.test/", null, r, response)
            .getStatusCode()
            .value());
    when(clients.findPostLogoutRedirectUris("client"))
        .thenReturn(List.of("https://client.test/logout"));
    assertEquals(
        400,
        c.confirmation("client", "https://client.test/logout", "x".repeat(129), r)
            .getStatusCode()
            .value());
    assertEquals(
        400,
        c.logout("client", "https://client.test/logout", "x".repeat(129), r, response)
            .getStatusCode()
            .value());
    assertTrue(
        c.confirmation("client", "https://client.test/logout", null, r)
            .getBody()
            .contains("_csrf"));
    assertTrue(
        c.confirmation("client", "https://client.test/logout", "<script>", r)
            .getBody()
            .contains("&lt;script&gt;"));
    for (String state : Arrays.asList(null, "", "state")) {
      String target =
          c.logout(
                  "client",
                  "https://client.test/logout",
                  state,
                  new MockHttpServletRequest(),
                  response)
              .getHeaders()
              .getLocation()
              .toString();
      assertEquals(
          state == null || state.isEmpty()
              ? "https://client.test/logout"
              : "https://client.test/logout?state=state",
          target);
    }
  }

  @Test
  void aRequestThatWaitedForLogoutCannotReuseAnInvalidatedBrowser() {
    var browser = new MockHttpSession();
    browser.invalidate();
    var request =
        new MockHttpServletRequest() {
          @Override
          public jakarta.servlet.http.HttpSession getSession(boolean create) {
            return browser;
          }
        };
    var auth =
        new AuthController(
            mock(DiscoveryService.class),
            ordinaryPushedRequests(),
            mock(AuthorizationService.class),
            mock(TokenService.class),
            mock(ConsentService.class),
            mfaPolicy,
            events,
            security,
            mock(OpSessionManager.class),
            mock(PasskeyService.class),
            mock(es.construk.authserver.service.SessionSecurityService.class));
    assertEquals(
        "login_required",
        assertThrows(OAuthRedirectException.class, () -> authorize(auth, request, null)).getCode());
    var revocations = mock(AuthorizationRevocationService.class);
    var logout =
        new LogoutController(
            mock(ClientRepository.class),
            revocations,
            mock(es.construk.authserver.service.PairwiseSubjectService.class));
    assertEquals(
        303,
        logout
            .logout(null, null, null, request, new MockHttpServletResponse())
            .getStatusCode()
            .value());
    verifyNoInteractions(revocations);
    var unavailable =
        new es.construk.authserver.web.AuthorizationErrors(mock(AuthorizationService.class))
            .response(new MockHttpServletRequest(), "temporarily_unavailable");
    assertEquals(503, unavailable.getStatusCode().value());
    assertEquals("1", unavailable.getHeaders().getFirst("Retry-After"));
  }

  @Test
  void transientDatabaseFailuresReturnARetryableProtocolResponseWithoutErrorDetails() {
    var errors =
        new es.construk.authserver.web.AuthorizationErrors(mock(AuthorizationService.class));
    var handler = new OAuthExceptionHandler(errors);
    for (var error :
        List.of(
            new org.springframework.dao.CannotAcquireLockException("private database detail"),
            new org.springframework.dao.DataAccessResourceFailureException(
                "private connection detail"))) {
      var response = handler.unavailableDatabase(error, new MockHttpServletRequest());
      assertEquals(503, response.getStatusCode().value());
      assertEquals(Map.of("error", "temporarily_unavailable"), response.getBody());
      assertEquals("1", response.getHeaders().getFirst("Retry-After"));
    }
  }

  @Test
  void identityRecencyHasAStableProductErrorWithoutChangingOauthResponses() {
    var handler =
        new OAuthExceptionHandler(
            new es.construk.authserver.web.AuthorizationErrors(mock(AuthorizationService.class)));
    var response = handler.identityReauthenticationRequired();
    assertEquals(403, response.getStatusCode().value());
    assertEquals(Map.of("error", "reauthentication_required"), response.getBody());
    assertEquals(403, new IdentityReauthenticationRequiredException().getStatusCode().value());
    assertEquals(
        Map.of("error", "invalid_grant"),
        handler
            .handleJson(new OAuthJsonException("invalid_grant"), new MockHttpServletRequest())
            .getBody());
  }

  private es.construk.authserver.service.PushedAuthorizationRequestService
      ordinaryPushedRequests() {
    var pushed = mock(es.construk.authserver.service.PushedAuthorizationRequestService.class);
    when(pushed.authorizationRequest(any(jakarta.servlet.http.HttpServletRequest.class)))
        .thenAnswer(
            invocation ->
                es.construk.authserver.util.AuthorizeRequests.from(
                    invocation
                        .<jakarta.servlet.http.HttpServletRequest>getArgument(0)
                        .getParameterMap()));
    return pushed;
  }
}
