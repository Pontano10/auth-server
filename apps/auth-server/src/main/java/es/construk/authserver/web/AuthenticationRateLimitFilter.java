package es.construk.authserver.web;

import es.construk.authserver.config.OidcProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Shared protection for authentication endpoints. Keys are HMAC pseudonyms and the backing store
 * is required in the clustered profile; database failures propagate to the availability filter.
 *
 * <p>Client IP uses {@link HttpServletRequest#getRemoteAddr()}, which reflects forwarded headers
 * only from configured trusted proxies. Origin buckets are added only for configured origins, so
 * arbitrary attacker supplied Origin values cannot create unbounded database keys.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class AuthenticationRateLimitFilter extends OncePerRequestFilter {
  private static final int ACCOUNT_LIMIT = 10;
  private static final Duration WINDOW = Duration.ofSeconds(60);

  private final RateLimitStore store;
  private final SharedStateKeyHasher hasher;
  private final OidcProperties oidc;

  @Autowired
  public AuthenticationRateLimitFilter(
      RateLimitStore store, SharedStateKeyHasher hasher, OidcProperties oidc) {
    this.store = store;
    this.hasher = hasher;
    this.oidc = oidc;
  }

  /** Test convenience; production always injects the configured shared implementation. */
  public AuthenticationRateLimitFilter() {
    this(
        new InMemoryRateLimitStore(),
        new SharedStateKeyHasher("test-only-auth-rate-limit-pepper-with-32-chars"),
        new OidcProperties());
  }

  AuthenticationRateLimitFilter(java.util.function.LongSupplier nanoTime) {
    this(
        new InMemoryRateLimitStore(nanoTime),
        new SharedStateKeyHasher("test-only-auth-rate-limit-pepper-with-32-chars"),
        new OidcProperties());
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String path = request.getRequestURI().substring(request.getContextPath().length());
    if (path.startsWith("/passkeys/")) path = "/passkeys";
    if (path.startsWith("/login/federated/") && path.endsWith("/start")) path = "/login/federated/start";
    if (path.startsWith("/login/federated/") && path.endsWith("/backchannel-logout"))
      path = "/login/federated/backchannel-logout";
    if (path.startsWith("/federation/link/")) path = "/federation/link";
    int limit =
        switch (path) {
          case "/login", "/password/recovery/request" -> 20;
          case "/passkeys",
              "/login/passkey/options",
              "/login/passkey/verify",
              "/login/email/verify",
              "/federation/link",
              "/login/federated/start",
              "/mfa/passkey/options",
              "/mfa/passkey/verify",
              "/mfa/passkey/recovery",
              "/mfa/recovery/verify",
              "/mfa/verify",
              "/mfa/resend",
              "/password/change",
              "/password/recovery/confirm",
              "/invitation/accept" ->
              30;
          case "/device/lookup", "/login/email/request" -> 10;
          case "/login/federated/backchannel-logout" -> 60;
          case "/device_authorization" -> 30;
          case "/token", "/revoke" -> 120;
          case "/introspect" -> 600;
          default -> 0;
        };
    if (limit == 0 || !"POST".equals(request.getMethod())) {
      chain.doFilter(request, response);
      return;
    }

    for (BucketKey key : keys(request, path, limit)) {
      if (!store.allow(hasher.rateLimitKey(key.value()), key.limit(), WINDOW)) {
        es.construk.authserver.ops.AuthMetrics.rateLimited(path);
        response.setStatus(429);
        response.setHeader("Retry-After", "60");
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"temporarily_unavailable\"}");
        return;
      }
    }
    chain.doFilter(request, response);
  }

  private List<BucketKey> keys(HttpServletRequest request, String path, int limit) {
    var keys = new ArrayList<BucketKey>(4);
    keys.add(new BucketKey("ip:" + request.getRemoteAddr() + ":" + path, limit));

    if (path.equals("/login") || path.equals("/password/recovery/request")) {
      String username = AuthHandlers.username(request);
      if (username != null && !username.isEmpty() && username.length() <= 255)
        keys.add(new BucketKey("account:" + username.trim().toLowerCase(Locale.ROOT) + ":" + path, ACCOUNT_LIMIT));
    }

    String clientId = clientId(request);
    if (clientId != null && !clientId.isBlank() && clientId.length() <= 100)
      keys.add(new BucketKey("client:" + clientId + ":" + path, limit));

    String origin = allowedOrigin(request.getHeader("Origin"));
    if (origin != null) keys.add(new BucketKey("origin:" + origin + ":" + path, limit));
    return keys;
  }

  private static String clientId(HttpServletRequest request) {
    String form = request.getParameter("client_id");
    if (form != null && !form.isBlank()) return form.trim();
    String authorization = request.getHeader("Authorization");
    if (authorization == null
        || authorization.length() > 1024
        || !authorization.regionMatches(true, 0, "Basic ", 0, 6)) return null;
    try {
      String decoded =
          new String(
              java.util.Base64.getDecoder().decode(authorization.substring(6).trim()),
              StandardCharsets.UTF_8);
      int separator = decoded.indexOf(':');
      return separator <= 0
          ? null
          : URLDecoder.decode(decoded.substring(0, separator), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  private String allowedOrigin(String value) {
    if (value == null || value.length() > 512 || oidc.getAllowedOrigins() == null) return null;
    try {
      URI candidate = URI.create(value);
      if (!candidate.isAbsolute()
          || candidate.getHost() == null
          || candidate.getRawUserInfo() != null
          || candidate.getRawQuery() != null
          || candidate.getRawFragment() != null
          || (candidate.getRawPath() != null && !candidate.getRawPath().isEmpty())
          || !(candidate.getScheme().equalsIgnoreCase("http")
              || candidate.getScheme().equalsIgnoreCase("https"))) return null;
      String normalized = normalize(candidate);
      return oidc.getAllowedOrigins().stream()
              .filter(configured -> configured != null)
              .map(AuthenticationRateLimitFilter::toUri)
              .filter(java.util.Objects::nonNull)
              .map(AuthenticationRateLimitFilter::normalize)
              .anyMatch(normalized::equals)
          ? normalized
          : null;
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  private static URI toUri(String value) {
    try {
      return URI.create(value);
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  private static String normalize(URI uri) {
    String host = uri.getHost().toLowerCase(Locale.ROOT);
    int port = uri.getPort();
    boolean defaultPort =
        port == -1
            || (port == 80 && uri.getScheme().equalsIgnoreCase("http"))
            || (port == 443 && uri.getScheme().equalsIgnoreCase("https"));
    return uri.getScheme().toLowerCase(Locale.ROOT)
        + "://"
        + host
        + (defaultPort ? "" : ":" + port);
  }

  int trackedKeys() {
    return store.trackedKeys();
  }

  private record BucketKey(String value, int limit) {}
}
