package es.construk.authserver.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Per-instance protection; deployments with multiple nodes also need a shared proxy limit. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class AuthenticationRateLimitFilter extends OncePerRequestFilter {
  private record Bucket(long startsAt, int count) {}

  private final Map<String, Bucket> buckets = new HashMap<>();
  private final java.util.function.LongSupplier nanoTime;
  private static final int MAX_BUCKETS = 10_000;

  public AuthenticationRateLimitFilter() {
    this(System::nanoTime);
  }

  AuthenticationRateLimitFilter(java.util.function.LongSupplier nanoTime) {
    this.nanoTime = java.util.Objects.requireNonNull(nanoTime);
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String path = request.getRequestURI().substring(request.getContextPath().length());
    if (path.startsWith("/passkeys/")) path = "/passkeys";
    int limit =
        switch (path) {
          case "/login", "/password/recovery/request" -> 20;
          case "/passkeys",
              "/mfa/passkey/options",
              "/mfa/passkey/verify",
              "/mfa/passkey/recovery",
              "/mfa/recovery/verify",
              "/mfa/verify",
              "/mfa/resend",
              "/password/change",
              "/password/recovery/confirm" ->
              30;
          case "/token", "/revoke" -> 120;
          case "/introspect" -> 600;
          default -> 0;
        };
    if (limit > 0
        && "POST".equals(request.getMethod())
        && !allow(request.getRemoteAddr() + ":" + path, limit)) {
      response.setStatus(429);
      response.setHeader("Retry-After", "60");
      response.setContentType("application/json");
      response.getWriter().write("{\"error\":\"temporarily_unavailable\"}");
      return;
    }
    chain.doFilter(request, response);
  }

  private synchronized boolean allow(String key, int limit) {
    long now = nanoTime.getAsLong();
    Bucket bucket = buckets.get(key);
    if (bucket == null && buckets.size() >= MAX_BUCKETS) {
      buckets.values().removeIf(b -> now - b.startsAt() >= 60_000_000_000L);
      if (buckets.size() >= MAX_BUCKETS) return false;
    }
    if (bucket == null || now - bucket.startsAt() >= 60_000_000_000L) bucket = new Bucket(now, 0);
    if (bucket.count() >= limit) return false;
    buckets.put(key, new Bucket(bucket.startsAt(), bucket.count() + 1));
    return true;
  }
}
