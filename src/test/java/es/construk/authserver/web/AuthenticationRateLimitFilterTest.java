package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class AuthenticationRateLimitFilterTest {
  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.ValueSource(strings = {"/login", "/password/recovery/request"})
  void forgedForwardedHeadersCannotResetTheBudget(String protectedPath) throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    var allowed = new AtomicInteger();
    for (int i = 0; i < 21; i++) {
      var request = new MockHttpServletRequest("POST", "/auth-server" + protectedPath);
      request.setContextPath("/auth-server");
      request.setRemoteAddr("192.0.2.1");
      request.addHeader("X-Forwarded-For", "198.51.100." + i);
      var response = new MockHttpServletResponse();
      filter.doFilter(request, response, (req, res) -> allowed.incrementAndGet());
      if (i == 20) {
        assertEquals(429, response.getStatus());
        assertEquals("60", response.getHeader("Retry-After"));
      }
    }
    assertEquals(20, allowed.get());
  }

  @Test
  void concurrentRequestsCannotOverspendTheLoginBudget() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    var allowed = new AtomicInteger();
    try (var executor = Executors.newFixedThreadPool(8)) {
      var tasks = new java.util.ArrayList<Callable<Void>>();
      for (int i = 0; i < 50; i++)
        tasks.add(
            () -> {
              var request = new MockHttpServletRequest("POST", "/login");
              request.setRemoteAddr("192.0.2.2");
              filter.doFilter(
                  request, new MockHttpServletResponse(), (req, res) -> allowed.incrementAndGet());
              return null;
            });
      for (var result : executor.invokeAll(tasks)) result.get(5, TimeUnit.SECONDS);
    }
    assertEquals(20, allowed.get());
  }

  @Test
  void resetConfirmationHasItsOwnBoundedOriginBudget() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    var allowed = new AtomicInteger();
    for (int i = 0; i < 31; i++) {
      var req = new MockHttpServletRequest("POST", "/password/recovery/confirm");
      req.setRemoteAddr("192.0.2.3");
      var res = new MockHttpServletResponse();
      filter.doFilter(req, res, (a, b) -> allowed.incrementAndGet());
      if (i == 30) {
        assertEquals(429, res.getStatus());
        assertEquals("60", res.getHeader("Retry-After"));
      }
    }
    assertEquals(30, allowed.get());
  }
}
