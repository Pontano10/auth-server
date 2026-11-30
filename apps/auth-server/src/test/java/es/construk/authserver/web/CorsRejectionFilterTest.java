package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class CorsRejectionFilterTest {

  private static MockHttpServletRequest post(String origin) {
    var request = new MockHttpServletRequest("POST", "/auth-server/invitation/accept");
    request.setScheme("https");
    request.setServerName("auth.example.test");
    request.setServerPort(443);
    if (origin != null) request.addHeader("Origin", origin);
    return request;
  }

  @Test
  void countsARefusalAndLeavesTheResponseAlone() throws Exception {
    var registry = new SimpleMeterRegistry();
    Metrics.addRegistry(registry);
    try {
      var response = new MockHttpServletResponse();
      new CorsRejectionFilter()
          .doFilter(post("null"), response, (req, res) -> ((MockHttpServletResponse) res).setStatus(403));
      assertEquals(403, response.getStatus());
      assertEquals(1.0, registry.counter("auth.cors.rejected", "origin", "null").count());

      new CorsRejectionFilter()
          .doFilter(
              post("https://evil.example"),
              new MockHttpServletResponse(),
              (req, res) -> ((MockHttpServletResponse) res).setStatus(403));
      assertEquals(1.0, registry.counter("auth.cors.rejected", "origin", "other").count());
    } finally {
      Metrics.removeRegistry(registry);
    }
  }

  /** The logged path and method go through the same cleaning as the refusal log (P1.5). */
  @Test
  void theLoggedPathAndMethodCannotBreakTheLogLine() throws Exception {
    var request = post("https://evil.example");
    request.setServletPath("/x\r\nforged=1");
    request.setMethod("PO\nST");
    new CorsRejectionFilter()
        .doFilter(request, new MockHttpServletResponse(), (req, res) -> ((MockHttpServletResponse) res).setStatus(403));
    assertFalse(SecurityRefusalLogFilter.safePath("/x\r\nforged=1").contains("\n"));
    assertEquals("OTHER", SecurityRefusalLogFilter.safeMethod("PO\nST"));
  }

  @Test
  void onlyACrossOriginForbiddenWithoutAllowOriginIsARefusal() {
    var forbidden = new MockHttpServletResponse();
    forbidden.setStatus(403);
    assertTrue(CorsRejectionFilter.rejected(post("null"), forbidden));
    // Same origin: a 403 here is CSRF or authorization, not CORS.
    assertFalse(CorsRejectionFilter.rejected(post("https://auth.example.test"), forbidden));
    assertFalse(CorsRejectionFilter.rejected(post(null), forbidden));
    // An allowed origin that is then refused for another reason carries the allow-origin header.
    var allowed = new MockHttpServletResponse();
    allowed.setStatus(403);
    allowed.setHeader("Access-Control-Allow-Origin", "https://app.example.test");
    assertFalse(CorsRejectionFilter.rejected(post("https://app.example.test"), allowed));
    assertFalse(CorsRejectionFilter.rejected(post("null"), new MockHttpServletResponse()));
  }

  @Test
  void theOriginIsLoggedWithoutControlCharactersOrUnboundedLength() {
    assertEquals("https://a.example", CorsRejectionFilter.printable("https://a.example"));
    assertEquals("x?y?z", CorsRejectionFilter.printable("x\ny\rz"));
    assertEquals(121, CorsRejectionFilter.printable("a".repeat(500)).length());
  }
}
