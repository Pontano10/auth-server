package es.construk.authserver.web;

import es.construk.authserver.jpa.entity.Client;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Shared protection for authentication endpoints. Keys are HMAC pseudonyms and the backing store
 * is required in the clustered profile; database failures propagate to the availability filter.
 *
 * <p>Client IP uses {@link HttpServletRequest#getRemoteAddr()} (IPv6 by its /64, see {@link
 * ClientAddressKey}), which reflects forwarded headers
 * only from configured trusted proxies. Caller-supplied client and Origin values never select a
 * shared bucket; a per-client bucket is charged only after confidential-client authentication.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class AuthenticationRateLimitFilter extends OncePerRequestFilter {
  private static final int ACCOUNT_LIMIT = 10;
  private static final Duration WINDOW = Duration.ofSeconds(60);

  private final RateLimitStore store;
  private final SharedStateKeyHasher hasher;
  @Autowired
  public AuthenticationRateLimitFilter(RateLimitStore store, SharedStateKeyHasher hasher) {
    this.store = store;
    this.hasher = hasher;
  }

  /** Test convenience; production always injects the configured shared implementation. */
  public AuthenticationRateLimitFilter() {
    this(
        new InMemoryRateLimitStore(),
        new SharedStateKeyHasher("test-only-auth-rate-limit-pepper-with-32-chars"));
  }

  AuthenticationRateLimitFilter(java.util.function.LongSupplier nanoTime) {
    this(
        new InMemoryRateLimitStore(nanoTime),
        new SharedStateKeyHasher("test-only-auth-rate-limit-pepper-with-32-chars"));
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
              "/mfa/choose",
              "/password/change",
              "/password/recovery/confirm",
              "/invitation/accept",
              "/invitation/options",
              "/invitation/join",
              "/register/confirm" ->
              30;
          case "/device/lookup", "/login/email/request", "/register/request" -> 10;
          case "/login/federated/backchannel-logout", "/csp-report" -> 60;
          case "/device_authorization" -> 30;
          case "/par" -> 60;
          case "/token", "/revoke" -> 120;
          case "/introspect" -> 600;
          default -> 0;
        };
    boolean supportedMethod =
        "POST".equals(request.getMethod());
    if (limit == 0 || !supportedMethod) {
      chain.doFilter(request, response);
      return;
    }

    for (BucketKey key : keys(request, path, limit)) {
      var decision = store.check(hasher.rateLimitKey(key.value()), key.limit(), key.window());
      if (!decision.allowed()) {
        es.construk.authserver.ops.AuthMetrics.rateLimited(path);
        response.setStatus(429);
        response.setHeader("Retry-After", Long.toString(decision.retryAfterSeconds()));
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"temporarily_unavailable\"}");
        return;
      }
    }
    chain.doFilter(request, response);
  }

  private List<BucketKey> keys(HttpServletRequest request, String path, int limit) {
    var keys = new ArrayList<BucketKey>(2);
    // IPv6 counts by its /64: one client controls the whole prefix (ClientAddressKey).
    String remoteAddress = ClientAddressKey.of(request.getRemoteAddr());
    keys.add(new BucketKey("ip:" + remoteAddress + ":" + path, limit, WINDOW));

    if (path.equals("/login") || path.equals("/password/recovery/request")) {
      String username = AuthHandlers.username(request);
      if (username != null && !username.isEmpty() && username.length() <= 255)
        keys.add(
            new BucketKey(
                "account:" + username.trim().toLowerCase(Locale.ROOT) + ":" + remoteAddress + ":" + path,
                ACCOUNT_LIMIT,
                WINDOW));
    }
    return keys;
  }

  /** Charges a per-client endpoint budget only after secret or registered-key authentication. */
  public void chargeAuthenticatedClient(Client client) {
    if (client == null
        || !client.isConfidential()
        || !(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs))
      return;
    HttpServletRequest request = attrs.getRequest();
    if (!"POST".equals(request.getMethod())) return;
    String path = request.getRequestURI().substring(request.getContextPath().length());
    int limit =
        switch (path) {
          case "/token", "/revoke" -> 120;
          case "/introspect" -> 600;
          case "/device_authorization" -> 30;
          default -> 0;
        };
    if (limit == 0) return;
    if (!store.allow(
        hasher.rateLimitKey("client:" + client.getClientId() + ":" + path), limit, WINDOW)) {
      es.construk.authserver.ops.AuthMetrics.rateLimited(path);
      throw new ClientRateLimitExceededException();
    }
  }

  public static final class ClientRateLimitExceededException extends RuntimeException {
    private static final long serialVersionUID = 1L;
  }

  int trackedKeys() {
    return store.trackedKeys();
  }

  private record BucketKey(String value, int limit, Duration window) {}
}
