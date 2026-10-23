package es.construk.authserver.bff;

import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** CSRF check of the BFF (ADR 0018): session token in X-CSRF-Token plus a same-origin request. */
final class BffCsrf {
  private BffCsrf() {}

  static boolean sameOrigin(HttpServletRequest request, String origin) {
    String header = request.getHeader("Origin");
    if (header != null) return header.equals(origin);
    return "same-origin".equals(request.getHeader("Sec-Fetch-Site"));
  }

  static boolean valid(HttpServletRequest request, BffSession session, String origin) {
    String token = request.getHeader("X-CSRF-Token");
    return token != null
        && MessageDigest.isEqual(
            token.getBytes(StandardCharsets.UTF_8),
            session.csrfToken().getBytes(StandardCharsets.UTF_8))
        && sameOrigin(request, origin);
  }
}
