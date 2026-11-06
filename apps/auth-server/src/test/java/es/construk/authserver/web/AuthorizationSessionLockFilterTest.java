package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import java.io.IOException;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class AuthorizationSessionLockFilterTest {
  private final AuthorizationSessionLock locks = mock(AuthorizationSessionLock.class);
  private final AuthorizationSessionLock.Lease lease = mock(AuthorizationSessionLock.Lease.class);
  private final AuthorizationSessionLockFilter filter =
      new AuthorizationSessionLockFilter(locks, "AUTH_SESSION");

  @Test
  void holdsDistributedLockAroundSessionBackedAuthorizationRequest() throws Exception {
    when(locks.acquire("session-1")).thenReturn(lease);
    var request = request("/authorize", new Cookie("AUTH_SESSION", "session-1"));
    var response = new MockHttpServletResponse();
    var chain = new MockFilterChain();

    filter.doFilter(request, response, chain);

    assertNotNull(chain.getRequest());
    verify(locks).acquire("session-1");
    verify(lease).close();
  }

  @Test
  void doesNotAcquireForRequestsWithoutSessionCookieOrOutsideAuthorizationFlows()
      throws Exception {
    filter.doFilter(
        request("/authorize", (Cookie[]) null),
        new MockHttpServletResponse(),
        new MockFilterChain());
    filter.doFilter(
        request("/oauth2/jwks", new Cookie("AUTH_SESSION", "session-1")),
        new MockHttpServletResponse(),
        new MockFilterChain());
    filter.doFilter(
        request("/authorize", new Cookie("OTHER_COOKIE", "ignored")),
        new MockHttpServletResponse(),
        new MockFilterChain());

    verifyNoInteractions(locks);
  }

  @Test
  void timeoutFailsClosedWithRetryableNoStoreResponse() throws Exception {
    when(locks.acquire("session-1"))
        .thenThrow(new JdbcAuthorizationSessionLockManager.LockTimeoutException());
    var response = new MockHttpServletResponse();

    filter.doFilter(
        request("/mfa/verify", new Cookie("AUTH_SESSION", "session-1")),
        response,
        new MockFilterChain());

    assertEquals(503, response.getStatus());
    assertEquals("1", response.getHeader("Retry-After"));
    assertEquals("no-store", response.getHeader("Cache-Control"));
    assertTrue(response.getContentAsString().contains("temporarily_unavailable"));
  }

  @Test
  void invalidDatabaseLockFailsClosed() throws Exception {
    when(locks.acquire("session-1"))
        .thenThrow(new JdbcAuthorizationSessionLockManager.LockUnavailableException(
            new IllegalStateException("database unavailable")));
    var response = new MockHttpServletResponse();

    filter.doFilter(
        request("/consent/decide", new Cookie("AUTH_SESSION", "session-1")),
        response,
        new MockFilterChain());

    assertEquals(503, response.getStatus());
    assertEquals("no-store", response.getHeader("Cache-Control"));
  }

  @Test
  void duplicateSessionCookiesAreDroppedAndExpiredInsteadOfFailing() throws Exception {
    var response = new MockHttpServletResponse();
    var chain = new MockFilterChain();
    filter.doFilter(
        request(
            "/authorize",
            new Cookie("AUTH_SESSION", "session-1"),
            new Cookie("AUTH_SESSION", "session-2"),
            new Cookie("OTHER", "kept")),
        response,
        chain);

    assertEquals(200, response.getStatus());
    assertNotNull(chain.getRequest());
    var seen = ((jakarta.servlet.http.HttpServletRequest) chain.getRequest()).getCookies();
    assertEquals(1, seen.length);
    assertEquals("OTHER", seen[0].getName());
    var cleared = response.getHeaders("Set-Cookie");
    assertEquals(2, cleared.size());
    assertTrue(cleared.get(0).startsWith("AUTH_SESSION=;"), cleared.get(0));
    assertTrue(cleared.get(0).contains("Max-Age=0"), cleared.get(0));
    assertTrue(cleared.get(0).contains("Path=/auth-server"));
    assertTrue(cleared.get(1).matches(".*Path=/(;.*)?$"), cleared.get(1));
    verifyNoInteractions(locks);
  }

  @Test
  void blankNullAndOversizedSessionCookiesAreDroppedAndExpired() throws Exception {
    for (String value : new String[] {"", null, "x".repeat(257)}) {
      Cookie cookie = new Cookie("AUTH_SESSION", "valid");
      cookie.setValue(value);
      var response = new MockHttpServletResponse();
      var chain = new MockFilterChain();

      filter.doFilter(request("/authorize", cookie), response, chain);

      assertEquals(200, response.getStatus());
      assertNotNull(chain.getRequest());
      assertNull(((jakarta.servlet.http.HttpServletRequest) chain.getRequest()).getCookies());
      assertFalse(response.getHeaders("Set-Cookie").isEmpty());
    }
    verifyNoInteractions(locks);
  }

  @Test
  void committedResponseIsNotRewrittenWhenLockReleaseFails() throws Exception {
    when(locks.acquire("session-1"))
        .thenThrow(new JdbcAuthorizationSessionLockManager.LockUnavailableException(
            new IllegalStateException("database unavailable")));
    var response = new MockHttpServletResponse();
    response.flushBuffer();

    filter.doFilter(
        request("/authorize", new Cookie("AUTH_SESSION", "session-1")),
        response,
        new MockFilterChain());

    assertEquals(200, response.getStatus());
    verify(locks).acquire("session-1");
  }

  @Test
  void lockIsReleasedWhenDownstreamRequestFails() throws Exception {
    when(locks.acquire("session-1")).thenReturn(lease);
    var request = request("/login", new Cookie("AUTH_SESSION", "session-1"));
    var response = new MockHttpServletResponse();
    var chain =
        new jakarta.servlet.FilterChain() {
          @Override
          public void doFilter(
              jakarta.servlet.ServletRequest request, jakarta.servlet.ServletResponse response)
              throws IOException, ServletException {
            throw new ServletException("downstream failed");
          }
        };

    assertThrows(ServletException.class, () -> filter.doFilter(request, response, chain));
    verify(lease).close();
  }

  @Test
  void passkeyLoginEndpointsAcquireTheLockAndFailClosedIfUnavailable() throws Exception {
    for (String path : new String[] {
        "/login/passkey/status", "/login/passkey/options", "/login/passkey/verify"}) {
      reset(locks, lease);
      when(locks.acquire("session-1")).thenReturn(lease);
      var chain = new MockFilterChain();
      filter.doFilter(request(path, new Cookie("AUTH_SESSION", "session-1")),
          new MockHttpServletResponse(), chain);
      assertNotNull(chain.getRequest(), path);
      verify(locks).acquire("session-1");
      verify(lease).close();

      reset(locks);
      when(locks.acquire("session-1"))
          .thenThrow(new JdbcAuthorizationSessionLockManager.LockTimeoutException());
      var response = new MockHttpServletResponse();
      var blockedChain = new MockFilterChain();
      filter.doFilter(request(path, new Cookie("AUTH_SESSION", "session-1")), response, blockedChain);
      assertEquals(503, response.getStatus(), path);
      assertNull(blockedChain.getRequest(), path);
    }
  }

  @Test
  void scopesLockingToStatefulOpEndpoints() {
    for (String path :
        new String[] {
          "/authorize", "/login", "/logout", "/consent/status", "/mfa", "/passkeys/authenticate/verify",
          "/password/change", "/recover/confirm"
        }) assertTrue(AuthorizationSessionLockFilter.isStatefulAuthorizationPath(path), path);
    assertFalse(AuthorizationSessionLockFilter.isStatefulAuthorizationPath("/oauth2/token"));
    assertFalse(AuthorizationSessionLockFilter.isStatefulAuthorizationPath("/consented"));
    assertFalse(AuthorizationSessionLockFilter.isStatefulAuthorizationPath("/login-other"));
    assertFalse(AuthorizationSessionLockFilter.isStatefulAuthorizationPath(null));
  }

  private static MockHttpServletRequest request(String path, Cookie... cookies) {
    var request = new MockHttpServletRequest();
    request.setContextPath("/auth-server");
    request.setServletPath(path);
    if (cookies != null) request.setCookies(cookies);
    return request;
  }
}
