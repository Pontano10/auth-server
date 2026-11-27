package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;

class SecurityRefusalLogFilterTest {

  private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
  private final Logger logger = (Logger) LoggerFactory.getLogger(SecurityRefusalLogFilter.class);
  private final SimpleMeterRegistry registry = new SimpleMeterRegistry();

  @BeforeEach
  void attach() {
    appender.start();
    logger.addAppender(appender);
    Metrics.addRegistry(registry);
  }

  @AfterEach
  void detach() {
    logger.detachAppender(appender);
    Metrics.removeRegistry(registry);
  }

  private static void run(
      SecurityRefusalLogFilter filter, MockHttpServletRequest request, int status) throws Exception {
    filter.doFilter(
        request,
        new MockHttpServletResponse(),
        (req, res) -> ((MockHttpServletResponse) res).setStatus(status));
  }

  private static MockHttpServletRequest request(String uri) {
    var request = new MockHttpServletRequest("GET", uri);
    request.setQueryString("code=secret-code");
    return request;
  }

  private List<String> lines() {
    return appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
  }

  @Test
  void logsADenialWithTheTokenSubjectAndWithoutTheQuery() throws Exception {
    var request = request("/auth-server/admin/apps/other/clients");
    Jwt jwt =
        Jwt.withTokenValue("t").header("alg", "RS256").subject("user-123").claim("x", 1).build();
    request.setAttribute(
        RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME,
        new SecurityContextImpl(new JwtAuthenticationToken(jwt, AuthorityUtils.NO_AUTHORITIES)));

    run(new SecurityRefusalLogFilter(), request, 403);

    assertEquals(
        List.of(
            "security_refusal status=403 method=GET path=/auth-server/admin/apps/other/clients"
                + " actor=token:user-123"),
        lines());
    assertEquals(1.0, registry.counter("auth.security.refusals", "status", "403").count());
  }

  @Test
  void countsRateLimitsAndIgnoresOtherStatuses() throws Exception {
    var filter = new SecurityRefusalLogFilter();
    run(filter, request("/auth-server/login"), 429);
    run(filter, request("/auth-server/login"), 200);
    run(filter, request("/auth-server/login"), 401);

    assertEquals(
        List.of("security_refusal status=429 method=GET path=/auth-server/login actor=anonymous"),
        lines());
    assertEquals(1.0, registry.counter("auth.security.refusals", "status", "429").count());
  }

  @Test
  void neutralisesInjectedLinesAndMasksEmails() {
    assertEquals(
        "/auth-server/x??INFO?forged/_masked_/_masked_",
        SecurityRefusalLogFilter.safePath("/auth-server/x\r\nINFO forged/ana@example.test/a%40b"));
    assertEquals("-", SecurityRefusalLogFilter.safePath(null));
    assertTrue(SecurityRefusalLogFilter.safePath("/" + "a".repeat(300)).endsWith("..."));
    assertEquals("OTHER", SecurityRefusalLogFilter.safeMethod("GET\nX"));
  }

  @Test
  void tellsSessionsFromAnonymousAndNeverLogsTheName() throws Exception {
    var withSession = request("/auth-server/account/x");
    withSession
        .getSession(true)
        .setAttribute(
            HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
            new SecurityContextImpl(
                UsernamePasswordAuthenticationToken.authenticated(
                    "ana@example.test", null, AuthorityUtils.NO_AUTHORITIES)));
    assertEquals("session", SecurityRefusalLogFilter.actor(withSession));

    var anonymous = request("/auth-server/account/x");
    anonymous.setAttribute(
        RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME,
        new SecurityContextImpl(
            new AnonymousAuthenticationToken(
                "k", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"))));
    assertEquals("anonymous", SecurityRefusalLogFilter.actor(anonymous));

    var oddSubject = request("/x");
    Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("a b\nc").build();
    oddSubject.setAttribute(
        RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME,
        new SecurityContextImpl(new JwtAuthenticationToken(jwt, AuthorityUtils.NO_AUTHORITIES)));
    assertEquals("token", SecurityRefusalLogFilter.actor(oddSubject));

    // Opaque tokens of the admin and machine chains name the client or the subject.
    var machine = request("/auth-server/provision/apps/A/users");
    var principal =
        new org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal(
            "shop-backoffice", java.util.Map.of("client_id", "shop-backoffice"),
            AuthorityUtils.NO_AUTHORITIES);
    var token =
        new org.springframework.security.oauth2.core.OAuth2AccessToken(
            org.springframework.security.oauth2.core.OAuth2AccessToken.TokenType.BEARER, "t",
            Instant.now(), Instant.now().plusSeconds(60));
    machine.setAttribute(
        RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME,
        new SecurityContextImpl(
            new org.springframework.security.oauth2.server.resource.authentication
                .BearerTokenAuthentication(principal, token, AuthorityUtils.NO_AUTHORITIES)));
    assertEquals("token:shop-backoffice", SecurityRefusalLogFilter.actor(machine));
  }

  @Test
  void capsLinesPerMinuteAndReportsTheDropped() throws Exception {
    AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-11-26T10:00:00Z"));
    Clock clock =
        new Clock() {
          @Override
          public ZoneOffset getZone() {
            return ZoneOffset.UTC;
          }

          @Override
          public Clock withZone(java.time.ZoneId zone) {
            return this;
          }

          @Override
          public Instant instant() {
            return now.get();
          }
        };
    var filter = new SecurityRefusalLogFilter(clock);
    for (int i = 0; i < SecurityRefusalLogFilter.MAX_LINES_PER_MINUTE + 5; i++) {
      run(filter, request("/auth-server/token"), 429);
    }
    assertEquals(SecurityRefusalLogFilter.MAX_LINES_PER_MINUTE, lines().size());
    assertEquals(
        SecurityRefusalLogFilter.MAX_LINES_PER_MINUTE + 5.0,
        registry.counter("auth.security.refusals", "status", "429").count());

    now.set(now.get().plusSeconds(60));
    run(filter, request("/auth-server/token"), 429);
    List<String> lines = lines();
    assertTrue(lines.contains("security_refusal_suppressed count=5 (log cap per minute reached)"));
    assertFalse(lines.get(lines.size() - 1).contains("suppressed"));
  }
}
