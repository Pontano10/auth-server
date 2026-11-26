package es.construk.authserver.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.filter.OncePerRequestFilter;

/** Serializes stateful OP requests before Spring Session reads and saves the session. */
@Slf4j
public class AuthorizationSessionLockFilter extends OncePerRequestFilter {
  private final AuthorizationSessionLock locks;
  private final String sessionCookieName;

  public AuthorizationSessionLockFilter(AuthorizationSessionLock locks, String sessionCookieName) {
    this.locks = locks;
    this.sessionCookieName = sessionCookieName;
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    CookieLookup lookup = sessionCookie(request);
    if (lookup.invalid()) {
      // A duplicated, empty or oversized session cookie used to fail with a bare 400 on every
      // request until the user cleared the browser data. Ignore it, expire it, and let the flow
      // start with a fresh session.
      expireSessionCookie(request, response);
      request = withoutSessionCookie(request);
      lookup = new CookieLookup(null, false);
    }
    if (lookup.id() == null || !isStatefulAuthorizationPath(request.getServletPath())) {
      chain.doFilter(request, response);
      return;
    }

    try (var ignored = locks.acquire(lookup.id())) {
      chain.doFilter(request, response);
    } catch (JdbcAuthorizationSessionLockManager.LockTimeoutException ex) {
      unavailable(response, "OP session is busy");
    } catch (JdbcAuthorizationSessionLockManager.LockUnavailableException ex) {
      log.warn(
          "OP session coordination unavailable ({})",
          rootCause(ex).getClass().getSimpleName());
      unavailable(response, "OP session coordination is unavailable");
    }
  }

  static boolean isStatefulAuthorizationPath(String path) {
    return path != null
        && (path.equals("/authorize")
            || under(path, "/login")
            || path.equals("/logout")
            || under(path, "/consent")
            || under(path, "/group-select")
            || under(path, "/mfa")
            || under(path, "/passkeys")
            || under(path, "/federation")
            || under(path, "/password")
            || under(path, "/recover"));
  }

  private static boolean under(String path, String base) {
    return path.equals(base) || path.startsWith(base + "/");
  }

  private CookieLookup sessionCookie(HttpServletRequest request) {
    Cookie[] cookies = request.getCookies();
    if (cookies == null) return new CookieLookup(null, false);
    String id = null;
    for (Cookie cookie : cookies) {
      if (!sessionCookieName.equals(cookie.getName())) continue;
      if (id != null
          || cookie.getValue() == null
          || cookie.getValue().isBlank()
          || cookie.getValue().length() > 256)
        return new CookieLookup(null, true);
      id = cookie.getValue();
    }
    return new CookieLookup(id, false);
  }

  private void expireSessionCookie(HttpServletRequest request, HttpServletResponse response) {
    String contextPath = request.getContextPath();
    var paths = new java.util.LinkedHashSet<String>();
    paths.add(contextPath == null || contextPath.isEmpty() ? "/" : contextPath);
    paths.add("/");
    for (String path : paths) {
      response.addHeader(
          "Set-Cookie",
          sessionCookieName
              + "=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path="
              + path
              + "; HttpOnly; SameSite=Lax"
              + (request.isSecure() ? "; Secure" : ""));
    }
  }

  private HttpServletRequest withoutSessionCookie(HttpServletRequest request) {
    return new HttpServletRequestWrapper(request) {
      @Override
      public Cookie[] getCookies() {
        Cookie[] all = super.getCookies();
        if (all == null) return null;
        Cookie[] kept =
            java.util.Arrays.stream(all)
                .filter(cookie -> !sessionCookieName.equals(cookie.getName()))
                .toArray(Cookie[]::new);
        return kept.length == 0 ? null : kept;
      }
    };
  }

  private static void unavailable(HttpServletResponse response, String message) throws IOException {
    if (response.isCommitted()) return;
    response.resetBuffer();
    response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
    response.setHeader("Retry-After", "1");
    response.setHeader("Cache-Control", "no-store");
    response.setContentType("application/json");
    response.getWriter().write("{\"error\":\"temporarily_unavailable\",\"error_description\":\"");
    response.getWriter().write(message);
    response.getWriter().write("\"}");
  }

  private static Throwable rootCause(Throwable error) {
    Throwable cause = error;
    while (cause.getCause() != null) cause = cause.getCause();
    return cause;
  }

  private record CookieLookup(String id, boolean invalid) {}
}
