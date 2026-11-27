package es.construk.authserver.web;

import io.micrometer.core.instrument.Metrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.time.Clock;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * ASVS V16.3.2 / V16.3.3: logs every refused request (403: authorization denied, CSRF or CORS
 * refusal; 429: abuse limit), whatever produced it (Spring Security, a service check across
 * applications or a rate limit), and counts it in {@code auth.security.refusals}.
 *
 * <p>The line carries the request id (MDC), method, path without query string (codes and tokens
 * never reach the log), status and the kind of actor: the token subject (a user or client id,
 * never an e-mail), {@code session} or {@code anonymous}. The path keeps only safe characters, so
 * a client cannot inject lines (V16.4.1), and segments with an {@code @} become {@code _masked_}. Lines are
 * capped per instance and minute so a flood cannot fill the disk; the counter always counts.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class SecurityRefusalLogFilter extends OncePerRequestFilter {
  static final int MAX_LINES_PER_MINUTE = 60;
  private static final Logger log = LoggerFactory.getLogger(SecurityRefusalLogFilter.class);
  private static final Pattern UNSAFE = Pattern.compile("[^A-Za-z0-9/._~%:+=,-]");
  private static final Pattern SUBJECT = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
  private static final int MAX_PATH = 160;

  private final Clock clock;
  private long window = -1;
  private int lines;
  private int suppressed;

  public SecurityRefusalLogFilter() {
    this(Clock.systemUTC());
  }

  SecurityRefusalLogFilter(Clock clock) {
    this.clock = clock;
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    chain.doFilter(request, response);
    int status = response.getStatus();
    if (status != 403 && status != 429) return;
    Metrics.counter("auth.security.refusals", "status", Integer.toString(status)).increment();
    if (!allowLine()) return;
    log.warn(
        "security_refusal status={} method={} path={} actor={}",
        status,
        safeMethod(request.getMethod()),
        safePath(request.getRequestURI()),
        actor(request));
  }

  /** Per-instance cap; reports how many lines it dropped when the next minute starts. */
  private synchronized boolean allowLine() {
    long minute = clock.millis() / 60_000;
    if (minute != window) {
      if (suppressed > 0) {
        log.warn("security_refusal_suppressed count={} (log cap per minute reached)", suppressed);
      }
      window = minute;
      lines = 0;
      suppressed = 0;
    }
    if (lines >= MAX_LINES_PER_MINUTE) {
      suppressed++;
      return false;
    }
    lines++;
    return true;
  }

  static String safeMethod(String method) {
    return method != null && method.matches("[A-Z]{1,10}") ? method : "OTHER";
  }

  static String safePath(String uri) {
    if (uri == null || uri.isEmpty()) return "-";
    String[] segments = uri.split("/", -1);
    for (int i = 0; i < segments.length; i++) {
      String s = segments[i].toLowerCase(java.util.Locale.ROOT);
      if (s.contains("@") || s.contains("%40")) segments[i] = "_masked_";
    }
    String path = UNSAFE.matcher(String.join("/", segments)).replaceAll("?");
    return path.length() > MAX_PATH ? path.substring(0, MAX_PATH) + "..." : path;
  }

  static String actor(HttpServletRequest request) {
    Authentication auth = authentication(request);
    if (auth == null || auth instanceof AnonymousAuthenticationToken || !auth.isAuthenticated()) {
      return "anonymous";
    }
    if (auth instanceof JwtAuthenticationToken jwt) {
      String sub = jwt.getToken().getSubject();
      return sub != null && SUBJECT.matcher(sub).matches() ? "token:" + sub : "token";
    }
    // Opaque tokens (admin, machine and /userinfo chains): the subject or, for a machine token,
    // the client id.
    if (auth
        instanceof
        org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication
            bearer) {
      String sub = bearer.getName();
      return sub != null && SUBJECT.matcher(sub).matches() ? "token:" + sub : "token";
    }
    return "session";
  }

  private static Authentication authentication(HttpServletRequest request) {
    Object ctx = request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME);
    if (ctx == null) {
      HttpSession session = request.getSession(false);
      if (session != null) {
        ctx = session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
      }
    }
    return ctx instanceof SecurityContext sc ? sc.getAuthentication() : null;
  }

  @Override
  protected boolean shouldNotFilterErrorDispatch() {
    return true;
  }
}
