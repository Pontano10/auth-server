package es.construk.authserver.bff;

import es.construk.authserver.util.TokenDigests;
import es.construk.authserver.web.AuthorizationSessionLock;
import es.construk.authserver.web.JdbcAuthorizationSessionLockManager.LockUnavailableException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

/**
 * Bounded proxy `/bff/portal-admin/api/{route}` → `{issuer}/admin/{route}` (ADR 0018). The
 * destination is fixed; the BFF adds the session's bearer token and never forwards cookies.
 */
@Slf4j
@RestController
public class BffApiProxyController {
  static final Duration REFRESH_MARGIN = Duration.ofSeconds(30);
  private static final Set<String> UNSAFE = Set.of("POST", "PUT", "PATCH", "DELETE");
  private static final List<String> FORWARDED_HEADERS =
      List.of("Accept", "Content-Type", "Accept-Language");
  private static final Pattern ROUTE = Pattern.compile("[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*");
  private static final Pattern COORDINATE_CARD_ISSUE =
      Pattern.compile("superadmin/users/[^/]+/coordinate-card");
  private static final Pattern QUERY = Pattern.compile("[A-Za-z0-9._~\\-=&%+,:@*]{0,2048}");
  private static final int LOCK_STRIPES = 64;

  private final BffPortalAdminProperties properties;
  private final BffSessionStore sessions;
  private final BffOidcClient oidc;
  private final BffHttp http;
  private final AuthorizationSessionLock sharedLocks;
  private final Object[] locks = new Object[LOCK_STRIPES];

  public BffApiProxyController(
      BffPortalAdminProperties properties,
      BffSessionStore sessions,
      BffOidcClient oidc,
      BffHttp http,
      ObjectProvider<AuthorizationSessionLock> sharedLocks) {
    this.properties = properties;
    this.sessions = sessions;
    this.oidc = oidc;
    this.http = http;
    this.sharedLocks = sharedLocks.getIfAvailable();
    for (int i = 0; i < LOCK_STRIPES; i++) locks[i] = new Object();
  }

  @GetMapping(BffPortalAdminProperties.PATH + "/api/**")
  public void read(HttpServletRequest request, HttpServletResponse response) throws IOException {
    proxy(request, response);
  }

  /** State-changing calls; {@link #proxy} requires the CSRF token and the same origin. */
  @RequestMapping(
      value = BffPortalAdminProperties.PATH + "/api/**",
      method = {RequestMethod.POST, RequestMethod.PUT, RequestMethod.PATCH, RequestMethod.DELETE})
  public void write(HttpServletRequest request, HttpServletResponse response) throws IOException {
    proxy(request, response);
  }

  private void proxy(HttpServletRequest request, HttpServletResponse response) throws IOException {
    if (!properties.isEnabled()) {
      response.sendError(HttpStatus.NOT_FOUND.value());
      return;
    }
    String prefix = request.getContextPath() + BffPortalAdminProperties.PATH + "/api/";
    String raw = request.getRequestURI();
    String route = raw.startsWith(prefix) ? raw.substring(prefix.length()) : "";
    String query = request.getQueryString();
    if (!safeRoute(route) || !safeQuery(query)) {
      response.sendError(HttpStatus.BAD_REQUEST.value());
      return;
    }
    Optional<String> rawId = BffCookies.read(request, BffCookies.SESSION);
    Optional<BffSession> session = rawId.flatMap(sessions::find);
    if (session.isEmpty()) {
      response.sendError(HttpStatus.UNAUTHORIZED.value());
      return;
    }
    String method = request.getMethod();
    boolean unsafe = UNSAFE.contains(method);
    boolean coordinateCardIssue =
        "POST".equals(method) && COORDINATE_CARD_ISSUE.matcher(route).matches();
    if (unsafe && !BffCsrf.valid(request, session.get(), properties.getOrigin())) {
      response.sendError(HttpStatus.FORBIDDEN.value());
      return;
    }
    byte[] body = unsafe ? readBody(request.getInputStream()) : new byte[0];
    if (body == null) {
      response.sendError(HttpStatus.PAYLOAD_TOO_LARGE.value());
      return;
    }
    URI target =
        URI.create(properties.getIssuer() + "/admin/" + route + (query == null ? "" : "?" + query));
    try {
      URI upstream = oidc.backchannelUri(target);
      BffSession current = fresh(rawId.get(), session.get(), false);
      BffHttp.Response answer = forward(request, method, upstream, body, current, coordinateCardIssue);
      if (answer.status() == 401 && !unsafe) {
        current = fresh(rawId.get(), current, true);
        answer = forward(request, method, upstream, body, current, coordinateCardIssue);
        if (answer.status() == 401) {
          endSession(rawId.get(), response);
          response.sendError(HttpStatus.UNAUTHORIZED.value());
          return;
        }
      }
      write(answer, response);
    } catch (LockUnavailableException ex) {
      log.warn("BFF session coordination unavailable ({})", ex.getClass().getSimpleName());
      response.setHeader("Retry-After", "1");
      response.sendError(HttpStatus.SERVICE_UNAVAILABLE.value());
    } catch (BffOidcClient.InvalidGrantException ex) {
      endSession(rawId.get(), response);
      response.sendError(HttpStatus.UNAUTHORIZED.value());
    } catch (BffOidcClient.OidcException | IOException ex) {
      log.warn("BFF proxy failed ({})", ex.getClass().getSimpleName());
      response.sendError(HttpStatus.BAD_GATEWAY.value());
    }
  }

  /**
   * Returns the session with a usable access token. One refresh at a time per session: concurrent
   * requests wait for it and then reuse the new token instead of spending the refresh token again.
   */
  BffSession fresh(String rawId, BffSession seen, boolean force)
      throws BffOidcClient.OidcException {
    if (!force && !stale(seen)) return seen;
    String digest = TokenDigests.digest(rawId);
    if (sharedLocks != null) {
      try (var ignored = sharedLocks.acquire("bff-refresh:" + digest)) {
        return refreshUnderLock(rawId, seen, force);
      }
    }
    synchronized (locks[Math.floorMod(digest.hashCode(), LOCK_STRIPES)]) {
      return refreshUnderLock(rawId, seen, force);
    }
  }

  private BffSession refreshUnderLock(String rawId, BffSession seen, boolean force)
      throws BffOidcClient.OidcException {
    BffSession current = sessions.find(rawId).orElseThrow(
        () -> new BffOidcClient.InvalidGrantException("Session ended"));
    boolean refreshedMeanwhile =
        !current.tokens().accessToken().equals(seen.tokens().accessToken());
    if (refreshedMeanwhile || (!force && !stale(current))) return current;
    if (current.tokens().refreshToken() == null)
      throw new BffOidcClient.InvalidGrantException("No refresh token");
    BffOidcClient.TokenSet tokens = oidc.refresh(current.tokens().refreshToken());
    BffSession.Tokens renewed =
        new BffSession.Tokens(
            tokens.accessToken(),
            Instant.now().plusSeconds(tokens.expiresIn()),
            tokens.refreshToken() == null
                ? current.tokens().refreshToken()
                : tokens.refreshToken(),
            tokens.idToken() == null ? current.tokens().idToken() : tokens.idToken());
    var updated = sessions.update(rawId, s -> s.withTokens(renewed));
    if (updated.isEmpty()) {
      // Logout or back-channel logout won the race: the late refresh never restores the
      // session, and the rotated refresh token it obtained is revoked rather than orphaned.
      if (tokens.refreshToken() != null) oidc.revokeRefreshToken(tokens.refreshToken());
      throw new BffOidcClient.InvalidGrantException("Session ended");
    }
    return updated.get();
  }

  private static boolean stale(BffSession session) {
    Instant expires = session.tokens().accessTokenExpiresAt();
    return expires == null || !Instant.now().plus(REFRESH_MARGIN).isBefore(expires);
  }

  private BffHttp.Response forward(
      HttpServletRequest request,
      String method,
      URI target,
      byte[] body,
      BffSession session,
      boolean coordinateCardIssue)
      throws IOException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(target)
            .method(
                method,
                body.length == 0
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofByteArray(body))
            .header("Authorization", "Bearer " + session.tokens().accessToken());
    for (String name : FORWARDED_HEADERS) {
      String value = request.getHeader(name);
      if (value != null && value.length() <= 256 && value.chars().noneMatch(Character::isISOControl))
        builder.header(name, value);
    }
    return coordinateCardIssue
        ? http.send(builder, BffHttp.COORDINATE_CARD_TIMEOUT)
        : http.send(builder);
  }

  private static void write(BffHttp.Response answer, HttpServletResponse response)
      throws IOException {
    if (answer.status() >= 300 && answer.status() < 400) {
      response.sendError(HttpStatus.BAD_GATEWAY.value());
      return;
    }
    response.setStatus(answer.status());
    first(answer, "content-type").ifPresent(response::setContentType);
    response.setHeader("Cache-Control", first(answer, "cache-control").orElse("no-store"));
    response.getOutputStream().write(answer.body().getBytes(StandardCharsets.UTF_8));
  }

  private static Optional<String> first(BffHttp.Response answer, String name) {
    return answer.headers().entrySet().stream()
        .filter(e -> e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty())
        .map(e -> e.getValue().get(0))
        .findFirst();
  }

  static boolean safeRoute(String route) {
    if (route.isEmpty() || route.length() > 512 || !ROUTE.matcher(route).matches()) return false;
    for (String segment : route.split("/"))
      if (segment.equals(".") || segment.equals("..")) return false;
    return true;
  }

  private static boolean safeQuery(String query) {
    if (query == null) return true;
    if (!QUERY.matcher(query).matches()) return false;
    for (int i = 0; i < query.length(); i++) {
      if (query.charAt(i) == '%') {
        if (i + 2 >= query.length()
            || Character.digit(query.charAt(i + 1), 16) < 0
            || Character.digit(query.charAt(i + 2), 16) < 0) return false;
        i += 2;
      }
    }
    return true;
  }

  private void endSession(String rawId, HttpServletResponse response) {
    sessions.delete(rawId);
    BffCookies.clearSession(response);
  }

  /** Reads at most {@link BffHttp#MAX_BODY_BYTES}; returns null when the body is larger. */
  private static byte[] readBody(InputStream in) throws IOException {
    byte[] body = in.readNBytes(BffHttp.MAX_BODY_BYTES + 1);
    return body.length > BffHttp.MAX_BODY_BYTES ? null : body;
  }
}
