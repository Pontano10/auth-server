package es.construk.authserver.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Locale;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Per-instance protection; deployments with multiple nodes also need a shared proxy limit.
 *
 * <p>Requests are counted per client address and, for login and recovery, also per account. The
 * address is {@link HttpServletRequest#getRemoteAddr()}, which only reflects forwarded headers when
 * they come from a configured trusted proxy (see {@code server.tomcat.remoteip} in application.yml).
 * When the table is full, expired windows are dropped and then the least recently used ones, so a
 * flood of distinct keys never denies service to new clients.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class AuthenticationRateLimitFilter extends OncePerRequestFilter {
  private record Bucket(long startsAt, int count) {}

  private static final int MAX_BUCKETS = 10_000;
  private static final int ACCOUNT_LIMIT = 10;
  private static final long WINDOW_NANOS = 60_000_000_000L;

  private final LinkedHashMap<String, Bucket> buckets = new LinkedHashMap<>(16, 0.75f, true);
  private final java.util.function.LongSupplier nanoTime;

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
        && !(allow("ip:" + request.getRemoteAddr() + ":" + path, limit)
            && allowAccount(request, path))) {
      es.construk.authserver.ops.AuthMetrics.rateLimited(path);
      response.setStatus(429);
      response.setHeader("Retry-After", "60");
      response.setContentType("application/json");
      response.getWriter().write("{\"error\":\"temporarily_unavailable\"}");
      return;
    }
    chain.doFilter(request, response);
  }

  /** Bounds guessing against one account from many addresses; unrelated paths are unaffected. */
  private boolean allowAccount(HttpServletRequest request, String path) {
    if (!path.equals("/login") && !path.equals("/password/recovery/request")) return true;
    String username = AuthHandlers.username(request);
    if (username == null || username.isEmpty() || username.length() > 255) return true;
    return allow("account:" + username.toLowerCase(Locale.ROOT) + ":" + path, ACCOUNT_LIMIT);
  }

  private synchronized boolean allow(String key, int limit) {
    long now = nanoTime.getAsLong();
    Bucket bucket = buckets.get(key);
    if (bucket == null && buckets.size() >= MAX_BUCKETS) {
      buckets.values().removeIf(b -> now - b.startsAt() >= WINDOW_NANOS);
      var eldest = buckets.keySet().iterator();
      while (buckets.size() >= MAX_BUCKETS) {
        eldest.next();
        eldest.remove();
      }
    }
    if (bucket == null || now - bucket.startsAt() >= WINDOW_NANOS) bucket = new Bucket(now, 0);
    if (bucket.count() >= limit) return false;
    buckets.put(key, new Bucket(bucket.startsAt(), bucket.count() + 1));
    return true;
  }

  int trackedKeys() {
    synchronized (this) {
      return buckets.size();
    }
  }
}
