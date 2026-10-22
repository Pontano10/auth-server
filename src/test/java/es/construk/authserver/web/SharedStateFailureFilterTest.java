package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.config.OidcProperties;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class SharedStateFailureFilterTest {
  @Test
  void sharedDatabaseFailureRejectsAuthenticationWithoutLocalFallback() throws Exception {
    RateLimitStore unavailable =
        new RateLimitStore() {
          @Override
          public boolean allow(String keyDigest, int limit, Duration window) {
            throw new DataAccessResourceFailureException("private database diagnostic");
          }

          @Override
          public int trackedKeys() {
            return 0;
          }
        };
    var rateLimit =
        new AuthenticationRateLimitFilter(
            unavailable,
            new SharedStateKeyHasher("test-only-pepper-with-at-least-32-characters"),
            new OidcProperties());
    var request = new MockHttpServletRequest("POST", "/auth-server/login");
    request.setContextPath("/auth-server");
    request.setRemoteAddr("192.0.2.1");
    var response = new MockHttpServletResponse();
    var downstreamCalled = new AtomicBoolean();

    new SharedStateFailureFilter()
        .doFilter(
            request,
            response,
            (req, res) ->
                rateLimit.doFilter(
                    req, res, (ignoredReq, ignoredRes) -> downstreamCalled.set(true)));

    assertFalse(downstreamCalled.get());
    assertEquals(503, response.getStatus());
    assertEquals("1", response.getHeader("Retry-After"));
    assertEquals("no-store", response.getHeader("Cache-Control"));
    assertEquals("{\"error\":\"temporarily_unavailable\"}", response.getContentAsString());
    assertFalse(response.getContentAsString().contains("private database diagnostic"));
  }
}
