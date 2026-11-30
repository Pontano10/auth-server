package es.construk.authserver.web;

import es.construk.authserver.ops.AuthMetrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.cors.CorsUtils;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Leaves a trace when the CORS filter refuses a request. The refusal itself is a bare 403 with no
 * log line, so a hosted page that made browsers send {@code Origin: null} failed for every person
 * without anything showing up in the logs or the metrics. It changes nothing in the response.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 5)
public class CorsRejectionFilter extends OncePerRequestFilter {
  private static final Logger log = LoggerFactory.getLogger(CorsRejectionFilter.class);

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    try {
      chain.doFilter(request, response);
    } finally {
      if (rejected(request, response)) {
        String origin = request.getHeader(HttpHeaders.ORIGIN);
        // "null" is what a browser sends when a page hides its origin: almost always our own bug.
        boolean opaque = "null".equals(origin);
        AuthMetrics.corsRejected(opaque);
        log.warn(
            "CORS rejected {} {} origin={}",
            SecurityRefusalLogFilter.safeMethod(request.getMethod()),
            SecurityRefusalLogFilter.safePath(request.getServletPath()),
            opaque ? "null" : printable(origin));
      }
    }
  }

  /** A cross-origin request answered 403 without the allow-origin header was refused by CORS. */
  static boolean rejected(HttpServletRequest request, HttpServletResponse response) {
    return response.getStatus() == HttpServletResponse.SC_FORBIDDEN
        && CorsUtils.isCorsRequest(request)
        && response.getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN) == null;
  }

  /** The header is attacker-controlled: keep it short and free of control characters. */
  static String printable(String origin) {
    String cleaned = origin.replaceAll("[^A-Za-z0-9:/._\\-\\[\\]]", "?");
    return cleaned.length() > 120 ? cleaned.substring(0, 120) + "…" : cleaned;
  }
}
