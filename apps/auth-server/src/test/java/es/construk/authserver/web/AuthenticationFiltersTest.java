package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.exception.PasswordExpiredException;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.*;
import jakarta.servlet.FilterChain;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.*;

class AuthenticationFiltersTest {

  private MockHttpServletRequest loginFlow() {
    var request = new MockHttpServletRequest("POST", "/login");
    request.setServletPath("/login");
    var flow =
        PreAuthContext.start(
            request.getSession(),
            es.construk.authserver.data.request.AuthorizeRequest.builder()
                .responseType("code")
                .clientId("client")
                .scope("openid")
                .redirectUri("https://client.test/cb")
                .build(),
            null);
    flow.requirePassword();
    request.setParameter("transaction_id", flow.getTransactionId());
    request.setParameter("username", "alice");
    request.setParameter("password", "password");
    request.setParameter("client_id", "attacker-selected-client");
    request.addHeader("User-Agent", "test");
    return request;
  }

  @Test
  void passwordPolicyLimitsOneSourceUsingTheValidatedClient() throws Exception {
    var policies = mock(SecurityPolicyService.class);
    var users = mock(UserRepository.class);
    var clients = mock(es.construk.authserver.jpa.repository.ClientRepository.class);
    when(clients.existsById("client")).thenReturn(true);
    when(policies.forClient("client"))
        .thenReturn(new SecurityPolicy(2, 5, 5, 180, 15, 15, null));
    var filter = new LoginLockCheckFilter(
        mock(AccountSecurityService.class), policies, users, clients,
        new InMemoryRateLimitStore(() -> 0L),
        new SharedStateKeyHasher("test-only-pepper-with-more-than-32-characters"), null);
    var chain = mock(FilterChain.class);
    for (int i = 0; i < 2; i++)
      filter.doFilterInternal(loginFlow(), new MockHttpServletResponse(), chain);
    var denied = new MockHttpServletResponse();
    filter.doFilterInternal(loginFlow(), denied, chain);
    assertEquals(429, denied.getStatus());
    assertEquals("900", denied.getHeader("Retry-After"));
    var other = loginFlow();
    other.setRemoteAddr("192.0.2.11");
    filter.doFilterInternal(other, new MockHttpServletResponse(), chain);
    verify(chain, times(3)).doFilter(any(), any());
  }

  @Test
  void loginLockChecksRejectMissingTransactionsAndHonorTheValidatedClientLocks() throws Exception {
    var security = mock(AccountSecurityService.class);
    var policies = mock(SecurityPolicyService.class);
    var users = mock(UserRepository.class);
    var clients = mock(es.construk.authserver.jpa.repository.ClientRepository.class);
    var filter = new LoginLockCheckFilter(security, policies, users, clients);
    when(clients.existsById("client")).thenReturn(true);
    var chain = mock(FilterChain.class);
    assertTrue(filter.shouldNotFilter(new MockHttpServletRequest("GET", "/login")));
    assertFalse(filter.shouldNotFilter(loginFlow()));
    var missing = new MockHttpServletRequest("POST", "/login");
    missing.setParameter("username", "alice");
    missing.setParameter("client_id", "client");
    var response = new MockHttpServletResponse();
    filter.doFilterInternal(missing, response, chain);
    assertEquals("/login.html?error=session", response.getRedirectedUrl());
    for (String name : Arrays.asList(null, " ", "x".repeat(256))) {
      var request = loginFlow();
      request.removeParameter("username");
      if (name != null) request.addParameter("username", name);
      response = new MockHttpServletResponse();
      filter.doFilterInternal(request, response, chain);
      assertTrue(response.getRedirectedUrl().endsWith("&error=session"));
    }
    verifyNoInteractions(chain);
    var request = loginFlow();
    filter.doFilterInternal(request, new MockHttpServletResponse(), chain);
    verify(chain).doFilter(eq(request), any());
    User user = new User();
    user.setUserId("user");
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    for (String contact : Arrays.asList(null, "contact@example.test")) {
      when(policies.forClient("client"))
          .thenReturn(new SecurityPolicy(5, 5, 5, 180, 15, 15, contact));
      when(security.isPwdAllowed("user", "client")).thenReturn(false);
      when(security.isMfaAllowed("user", "client")).thenReturn(true);
      response = new MockHttpServletResponse();
      filter.doFilterInternal(request, response, chain);
      assertTrue(response.getRedirectedUrl().contains("locked=pwd"));
      assertFalse(response.getRedirectedUrl().contains("scope=all"));
      when(security.globallyLocked("user", false)).thenReturn(true);
      response = new MockHttpServletResponse();
      filter.doFilterInternal(request, response, chain);
      assertTrue(response.getRedirectedUrl().contains("locked=pwd&scope=all"));
      when(security.globallyLocked("user", false)).thenReturn(false);
      response = new MockHttpServletResponse();
      filter.doFilterInternal(request, response, chain);
      assertTrue(
          response.getRedirectedUrl().contains(PreAuthContext.get(request).getTransactionId()));
      when(security.isPwdAllowed("user", "client")).thenReturn(true);
      when(security.isMfaAllowed("user", "client")).thenReturn(false);
      response = new MockHttpServletResponse();
      filter.doFilterInternal(request, response, chain);
      assertTrue(response.getRedirectedUrl().contains("locked=mfa"));
    }
    when(security.isMfaAllowed("user", "client")).thenReturn(true);
    filter.doFilterInternal(request, new MockHttpServletResponse(), chain);
    verify(chain, times(2)).doFilter(eq(request), any());
    verify(security, never()).isPwdAllowed(any(), eq("attacker-selected-client"));
  }

  @Test
  void deletedClientsAndStorageOutagesProduceControlledLoginResponses() throws Exception {
    var security = mock(AccountSecurityService.class);
    var clients = mock(es.construk.authserver.jpa.repository.ClientRepository.class);
    var filter =
        new LoginLockCheckFilter(
            security, mock(SecurityPolicyService.class), mock(UserRepository.class), clients);
    var request = loginFlow();
    var chain = mock(FilterChain.class);
    var response = new MockHttpServletResponse();
    filter.doFilterInternal(request, response, chain);
    assertEquals("/login.html?error=session", response.getRedirectedUrl());
    assertNull(PreAuthContext.get(request));
    when(clients.existsById("client"))
        .thenThrow(
            new org.springframework.dao.DataAccessResourceFailureException(
                "private database details"));
    response = new MockHttpServletResponse();
    filter.doFilterInternal(loginFlow(), response, chain);
    assertEquals(503, response.getStatus());
    assertEquals("30", response.getHeader("Retry-After"));
    assertFalse(response.getContentAsString().contains("private database details"));
    verifyNoInteractions(chain);
  }

  @Test
  void loginLockChecksRejectAmbiguousPasswordsAndHandleVanishingClientsAndDisabledLocks()
      throws Exception {
    var security = mock(AccountSecurityService.class);
    var policies = mock(SecurityPolicyService.class);
    var users = mock(UserRepository.class);
    var clients = mock(es.construk.authserver.jpa.repository.ClientRepository.class);
    when(clients.existsById("client")).thenReturn(true);
    var filter =
        new LoginLockCheckFilter(
            security, policies, users, clients,
            new InMemoryRateLimitStore(() -> 0L),
            new SharedStateKeyHasher("test-only-pepper-with-more-than-32-characters"), null);
    var chain = mock(FilterChain.class);

    var withoutPassword = loginFlow();
    withoutPassword.removeParameter("password");
    var response = new MockHttpServletResponse();
    filter.doFilterInternal(withoutPassword, response, chain);
    assertTrue(response.getRedirectedUrl().endsWith("&error=session"));

    var twoPasswords = loginFlow();
    twoPasswords.setParameter("password", "one", "two");
    response = new MockHttpServletResponse();
    filter.doFilterInternal(twoPasswords, response, chain);
    assertTrue(response.getRedirectedUrl().endsWith("&error=session"));
    verifyNoInteractions(chain);

    // With the lock disabled (0 minutes) no password bucket is consumed.
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(1, 5, 5, 180, 0, 0, null));
    for (int i = 0; i < 3; i++)
      filter.doFilterInternal(loginFlow(), new MockHttpServletResponse(), chain);
    verify(chain, times(3)).doFilter(any(), any());

    // A client that vanishes while the policy is read ends the transaction safely.
    when(policies.forClient("client"))
        .thenThrow(new es.construk.authserver.exception.UnknownClientException());
    var vanishing = loginFlow();
    response = new MockHttpServletResponse();
    filter.doFilterInternal(vanishing, response, chain);
    assertEquals("/login.html?error=session", response.getRedirectedUrl());
    assertNull(PreAuthContext.get(vanishing));
    verify(chain, times(3)).doFilter(any(), any());
  }

  @Test
  void aCorrectPasswordClearsThePerSourceBudgetSoRepeatedSignInsAreNotThrottled() throws Exception {
    var security = mock(AccountSecurityService.class);
    var policies = mock(SecurityPolicyService.class);
    var clients = mock(es.construk.authserver.jpa.repository.ClientRepository.class);
    when(clients.existsById("client")).thenReturn(true);
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(2, 5, 5, 180, 15, 15, null));
    var store = new InMemoryRateLimitStore(() -> 0L);
    var hasher = new SharedStateKeyHasher("test-only-pepper-with-more-than-32-characters");
    var filter =
        new LoginLockCheckFilter(
            security, policies, mock(UserRepository.class), clients, store, hasher, null);
    var handlers = new AuthHandlers(security, store, hasher);
    var auth = new UsernamePasswordAuthenticationToken("user", null, List.of());
    var chain = mock(FilterChain.class);

    // Six correct sign-ins in a row with a budget of two failed attempts.
    for (int i = 0; i < 6; i++) {
      var request = loginFlow();
      var response = new MockHttpServletResponse();
      filter.doFilterInternal(request, response, chain);
      assertEquals(200, response.getStatus());
      handlers.onAuthenticationSuccess(request, new MockHttpServletResponse(), auth);
    }
    verify(chain, times(6)).doFilter(any(), any());

    // Failures are still counted: the third wrong attempt from the same place is refused.
    for (int i = 0; i < 2; i++) {
      var request = loginFlow();
      filter.doFilterInternal(request, new MockHttpServletResponse(), chain);
      handlers.onAuthenticationFailure(
          request, new MockHttpServletResponse(), new BadCredentialsException("bad"));
    }
    var refused = new MockHttpServletResponse();
    filter.doFilterInternal(loginFlow(), refused, chain);
    assertEquals(429, refused.getStatus());
    verify(chain, times(8)).doFilter(any(), any());

    // A success without a usable username leaves other buckets alone.
    var blank = loginFlow();
    blank.setParameter("username", " ");
    handlers.onAuthenticationSuccess(blank, new MockHttpServletResponse(), auth);
    blank.removeParameter("username");
    handlers.onAuthenticationSuccess(blank, new MockHttpServletResponse(), auth);
    refused = new MockHttpServletResponse();
    filter.doFilterInternal(loginFlow(), refused, chain);
    assertEquals(429, refused.getStatus());
  }

  @Test
  void anAccountGuessedFromManySourcesRefusesNetworksItHasNeverSeen() throws Exception {
    var security = mock(AccountSecurityService.class);
    var policies = mock(SecurityPolicyService.class);
    var users = mock(UserRepository.class);
    var clients = mock(es.construk.authserver.jpa.repository.ClientRepository.class);
    when(clients.existsById("client")).thenReturn(true);
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(5, 5, 5, 180, 15, 15, null));
    User user = new User();
    user.setUserId("user");
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    when(security.isPwdAllowed("user", "client")).thenReturn(true);
    when(security.isMfaAllowed("user", "client")).thenReturn(true);
    var filter = new LoginLockCheckFilter(security, policies, users, clients);
    var chain = mock(FilterChain.class);

    when(security.isPwdGuessingBlocked("user", "client", "127.0.0.1")).thenReturn(true);
    var response = new MockHttpServletResponse();
    filter.doFilterInternal(loginFlow(), response, chain);
    assertTrue(response.getRedirectedUrl().contains("locked=pwd"));
    verifyNoInteractions(chain);

    // The same account from a network that already signed in keeps working.
    var known = loginFlow();
    known.setRemoteAddr("192.0.2.20");
    filter.doFilterInternal(known, new MockHttpServletResponse(), chain);
    verify(chain).doFilter(eq(known), any());
  }

  @Test
  void authenticationHandlersBindCountersToTheTransactionAndRespectExpiredPasswords()
      throws Exception {
    var security = mock(AccountSecurityService.class);
    var handlers = new AuthHandlers(security);
    var auth = new UsernamePasswordAuthenticationToken("user", null, List.of());
    var response = new MockHttpServletResponse();
    handlers.onAuthenticationSuccess(new MockHttpServletRequest("POST", "/login"), response, auth);
    assertEquals("/login.html?error=session", response.getRedirectedUrl());
    var request = loginFlow();
    handlers.onAuthenticationSuccess(request, new MockHttpServletResponse(), auth);
    verify(security).onPwdSuccess("user", "client", "127.0.0.1", "test");
    assertEquals("user", PreAuthContext.get(request).getUserId());
    doThrow(new PasswordExpiredException())
        .when(security)
        .enforcePasswordAgeOrThrow("user", "client");
    response = new MockHttpServletResponse();
    handlers.onAuthenticationSuccess(request, response, auth);
    assertEquals(
        PreAuthContext.get(request).page("password.html") + "&expired",
        response.getRedirectedUrl());
    SecurityUser principal = mock(SecurityUser.class);
    when(principal.getUserId()).thenReturn("security-user");
    handlers.onAuthenticationSuccess(
        request,
        new MockHttpServletResponse(),
        new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    verify(security).onPwdSuccess("security-user", "client", "127.0.0.1", "test");
    handlers.onAuthenticationFailure(
        request, new MockHttpServletResponse(), new BadCredentialsException("bad"));
    verify(security).onPwdFailure("alice", "client", "127.0.0.1", "test");
    request.setParameter("username", " ");
    handlers.onAuthenticationFailure(
        request, new MockHttpServletResponse(), new BadCredentialsException("bad"));
    request.removeParameter("username");
    handlers.onAuthenticationFailure(
        request, new MockHttpServletResponse(), new BadCredentialsException("bad"));
    request.removeParameter("transaction_id");
    handlers.onAuthenticationFailure(
        request, new MockHttpServletResponse(), new BadCredentialsException("bad"));
  }

  @Test
  void authenticationBackendFailuresCannotLeaveAnAuthenticatedSession() throws Exception {
    var security = mock(AccountSecurityService.class);
    var handlers = new AuthHandlers(security);
    var request = loginFlow();
    var response = new MockHttpServletResponse();
    doThrow(
            new org.springframework.dao.DataAccessResourceFailureException(
                "private database details"))
        .when(security)
        .onPwdSuccess(any(), any(), any(), any());
    handlers.onAuthenticationSuccess(
        request, response, new UsernamePasswordAuthenticationToken("user", null, List.of()));
    assertEquals(503, response.getStatus());
    assertNull(request.getSession(false));
    response = new MockHttpServletResponse();
    handlers.onAuthenticationFailure(
        loginFlow(), response, new AuthenticationServiceException("private provider details"));
    assertEquals(503, response.getStatus());
    assertFalse(response.getContentAsString().contains("private provider details"));
  }

  @Test
  void aTransactionThatEndsDuringPasswordChecksCannotEstablishASession() throws Exception {
    var security = mock(AccountSecurityService.class);
    var handlers = new AuthHandlers(security);
    var request = loginFlow();
    var response = new MockHttpServletResponse();
    doAnswer(
            invocation -> {
              PreAuthContext.complete(request.getSession(), PreAuthContext.get(request));
              return null;
            })
        .when(security)
        .onPwdSuccess(any(), any(), any(), any());
    handlers.onAuthenticationSuccess(
        request, response, new UsernamePasswordAuthenticationToken("user", null, List.of()));
    assertEquals("/login.html?error=session", response.getRedirectedUrl());
    assertNull(request.getSession(false));
  }

  @Test
  void rateLimitsExpireAndStorageCannotGrowWithoutBound() throws Exception {
    AtomicLong clock = new AtomicLong(1);
    var filter = new AuthenticationRateLimitFilter(clock::get);
    var chain = mock(FilterChain.class);
    for (String path :
        List.of(
            "/login",
            "/mfa/verify",
            "/mfa/resend",
            "/password/change",
            "/token",
            "/revoke",
            "/introspect")) {
      int limit =
          path.equals("/login")
              ? 20
              : path.equals("/introspect")
                  ? 600
                  : (path.equals("/token") || path.equals("/revoke")) ? 120 : 30;
      for (int i = 0; i <= limit; i++) {
        var r = new MockHttpServletRequest("POST", path);
        var response = new MockHttpServletResponse();
        filter.doFilterInternal(r, response, chain);
        assertEquals(i < limit ? 200 : 429, response.getStatus());
        if (i == limit) assertEquals("60", response.getHeader("Retry-After"));
      }
      filter.doFilterInternal(
          new MockHttpServletRequest("GET", path), new MockHttpServletResponse(), chain);
    }
    clock.addAndGet(60_000_000_000L);
    var response = new MockHttpServletResponse();
    filter.doFilterInternal(new MockHttpServletRequest("POST", "/login"), response, chain);
    assertEquals(200, response.getStatus());
    filter = new AuthenticationRateLimitFilter(clock::get);
    for (int i = 0; i <= 10000; i++) {
      var r = new MockHttpServletRequest("POST", "/login");
      r.setRemoteAddr("ip-" + i);
      response = new MockHttpServletResponse();
      filter.doFilterInternal(r, response, chain);
      assertEquals(200, response.getStatus());
    }
    assertEquals(10000, filter.trackedKeys());
    clock.addAndGet(60_000_000_000L);
    var r = new MockHttpServletRequest("POST", "/login");
    r.setRemoteAddr("new-ip");
    response = new MockHttpServletResponse();
    filter.doFilterInternal(r, response, chain);
    assertEquals(200, response.getStatus());
    filter.doFilterInternal(
        new MockHttpServletRequest("POST", "/other"), new MockHttpServletResponse(), chain);
  }

  @Test
  void tokenParameterMapDoesNotExposeMutableArrays() throws Exception {
    var request = new MockHttpServletRequest("POST", "/token");
    request.addParameter("client_id", "trusted");
    request.addParameter("resource", "");
    request.addParameter("scope", "");
    new OAuthParameterFilter().doFilterInternal(request, new MockHttpServletResponse(), (req, res) -> {
      var wrapped = (jakarta.servlet.http.HttpServletRequest) req;
      var map = wrapped.getParameterMap();
      assertThrows(UnsupportedOperationException.class, () -> map.put("injected", new String[]{"x"}));
      map.get("client_id")[0] = "tampered";
      wrapped.getParameterValues("client_id")[0] = "also-tampered";
      assertEquals("trusted", wrapped.getParameter("client_id"));
      assertArrayEquals(new String[]{"trusted"}, wrapped.getParameterMap().get("client_id"));
      assertEquals("", wrapped.getParameter("resource"));
      assertNull(wrapped.getParameter("scope"));
    });
  }

  @Test
  void oauthInputsAndBasicWritesRejectAmbiguityAndCrossSiteRequests() throws Exception {
    var chain = mock(FilterChain.class);
    var oauth = new OAuthParameterFilter();
    for (String path : List.of("/token", "/introspect", "/revoke", "/logout")) {
      var r = new MockHttpServletRequest("POST", path);
      r.addParameter("client_id", "a", "b");
      var response = new MockHttpServletResponse();
      oauth.doFilterInternal(r, response, chain);
      assertEquals(400, response.getStatus());
    }
    var r = new MockHttpServletRequest("GET", "/authorize");
    r.addParameter("client_id", "a");
    oauth.doFilterInternal(r, new MockHttpServletResponse(), chain);
    oauth.doFilterInternal(
        new MockHttpServletRequest("GET", "/other"), new MockHttpServletResponse(), chain);
    var basic = new BasicApiRequestFilter();
    r = new MockHttpServletRequest("GET", "/api");
    r.addHeader("Sec-Fetch-Site", "cross-site");
    var response = new MockHttpServletResponse();
    basic.doFilterInternal(r, response, chain);
    assertEquals(403, response.getStatus());
    for (String content : Arrays.asList(null, "text/plain", "invalid[")) {
      r = new MockHttpServletRequest("POST", "/api");
      r.setContentType(content);
      response = new MockHttpServletResponse();
      basic.doFilterInternal(r, response, chain);
      assertEquals(415, response.getStatus());
    }
    for (String method : List.of("GET", "HEAD", "OPTIONS", "POST")) {
      r = new MockHttpServletRequest(method, "/api");
      r.setContentType("application/json");
      response = new MockHttpServletResponse();
      basic.doFilterInternal(r, response, chain);
      assertEquals(200, response.getStatus());
    }
    var properties = new OidcProperties();
    properties.setAllowedOrigins(List.of());
    var headers = new SecurityHeadersFilter(properties);
    response = new MockHttpServletResponse();
    headers.doFilterInternal(r, response, chain);
    assertTrue(response.getHeader("Content-Security-Policy").contains("frame-ancestors 'none'"));
    assertEquals("no-store", response.getHeader("Cache-Control"));
  }
}
