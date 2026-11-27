package es.construk.authserver;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.controller.CspReportController;
import org.junit.jupiter.api.Test;

/** ASVS L3 review: per-client PAR (10.4.13), CSP reports (3.4.7), COOP and CORP (3.4.8, 3.5.8). */
class AsvsL3HardeningTest extends SecurityFlowTestSupport {
  private final io.micrometer.core.instrument.simple.SimpleMeterRegistry registry =
      new io.micrometer.core.instrument.simple.SimpleMeterRegistry();

  @org.junit.jupiter.api.BeforeEach
  void addRegistry() {
    io.micrometer.core.instrument.Metrics.addRegistry(registry);
  }

  @org.junit.jupiter.api.AfterEach
  void removeRegistry() {
    io.micrometer.core.instrument.Metrics.removeRegistry(registry);
  }

  @Test
  void aClientThatRequiresParCannotStartAPlainAuthorizationRequest() throws Exception {
    var f = fixture(false);
    var client = f.client();
    client.setRequirePushedAuthorizationRequests(true);
    clients.saveAndFlush(client);
    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("client_id", client.getClientId())
                .param("redirect_uri", "https://client.test/cb")
                .param("response_type", "code")
                .param("scope", "openid")
                .param("state", "s1")
                .param("code_challenge", "a".repeat(43))
                .param("code_challenge_method", "S256"))
        .andExpect(status().isFound())
        .andExpect(
            header().string("Location", startsWith("https://client.test/cb?error=invalid_request")));
    // An unregistered redirect is never followed, PAR or not.
    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("client_id", client.getClientId())
                .param("redirect_uri", "https://evil.test/cb")
                .param("response_type", "code")
                .param("scope", "openid"))
        .andExpect(status().isBadRequest())
        .andExpect(header().doesNotExist("Location"));
  }

  @Test
  void everyPageReportsCspViolationsAndIsolatesItsWindow() throws Exception {
    mvc.perform(get("/auth-server/login.html").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(
            header().string("Content-Security-Policy", containsString("report-uri /auth-server/csp-report")))
        .andExpect(header().string("Cross-Origin-Opener-Policy", "same-origin"))
        .andExpect(header().string("Cross-Origin-Resource-Policy", "same-site"));
  }

  @Test
  void cspReportsAreAcceptedWithoutSessionOrCsrfAndOnlyCountTheDirective() throws Exception {
    double before = counter("script-src-elem");
    String legacy =
        "{\"csp-report\":{\"document-uri\":\"https://auth.test/auth-server/login.html?x=secret\","
            + "\"effective-directive\":\"script-src-elem\","
            + "\"blocked-uri\":\"https://evil.test/a.js?token=secret\"}}";
    mvc.perform(
            post("/auth-server" + CspReportController.REPORT_PATH)
                .contextPath("/auth-server")
                .contentType("application/csp-report")
                .content(legacy))
        .andExpect(status().isNoContent());
    String reporting =
        "[{\"type\":\"csp-violation\",\"body\":{\"effectiveDirective\":\"script-src-elem\","
            + "\"blockedURL\":\"inline\"}}]";
    mvc.perform(
            post("/auth-server" + CspReportController.REPORT_PATH)
                .contextPath("/auth-server")
                .contentType("application/reports+json")
                .content(reporting))
        .andExpect(status().isNoContent());
    assertEquals(before + 2, counter("script-src-elem"));
    for (String junk : new String[] {"", "not json", "{}", "[]", "{\"csp-report\":1}", "x".repeat(20_000)})
      mvc.perform(
              post("/auth-server" + CspReportController.REPORT_PATH)
                  .contextPath("/auth-server")
                  .contentType("application/csp-report")
                  .content(junk))
          .andExpect(status().isNoContent());
    assertEquals(before + 2, counter("script-src-elem"));
  }

  @Test
  void reportedValuesAreReducedToSafeTokens() {
    assertEquals("script-src", CspReportController.directive("script-src 'self'"));
    assertEquals("other", CspReportController.directive(null));
    assertEquals("other", CspReportController.directive("<script>"));
    assertEquals("other", CspReportController.directive("made-up-directive-42"));
    assertEquals("https://evil.test", CspReportController.origin("https://EVIL.test/a.js?t=1"));
    assertEquals("inline", CspReportController.origin("inline"));
    assertEquals("data", CspReportController.origin("data:text/html,hi"));
    assertEquals("-", CspReportController.origin(" "));
    assertEquals("-", CspReportController.origin(null));
    assertEquals("other", CspReportController.origin("relative/path"));
    assertEquals("other", CspReportController.origin("http://[bad"));
    assertEquals("other", CspReportController.origin("x-y+z:abc"));
  }

  @Test
  void anUnknownOpenerPolicyStopsTheStart() {
    org.junit.jupiter.api.Assertions.assertThrows(
        IllegalStateException.class,
        () -> new es.construk.authserver.web.SecurityHeadersFilter(oidcProperties(), "nope"));
    org.junit.jupiter.api.Assertions.assertThrows(
        IllegalStateException.class,
        () -> new es.construk.authserver.web.SecurityHeadersFilter(oidcProperties(), null));
  }

  private es.construk.authserver.config.OidcProperties oidcProperties() {
    var p = new es.construk.authserver.config.OidcProperties();
    p.setAllowedOrigins(java.util.List.of());
    return p;
  }

  private double counter(String directive) {
    var c = registry.find("auth.csp.violations").tag("directive", directive).counter();
    return c == null ? 0 : c.count();
  }
}
