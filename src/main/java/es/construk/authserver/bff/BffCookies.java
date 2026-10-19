package es.construk.authserver.bff;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Optional;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;

/** Cookies of the BFF (ADR 0018): `__Host-` prefix, Secure, HttpOnly and Path=/. */
public final class BffCookies {
  public static final String SESSION = "__Host-portal-admin-session";
  public static final String TRANSACTION = "__Host-portal-admin-tx";
  static final long TRANSACTION_MAX_AGE_SECONDS = 600;

  private BffCookies() {}

  public static Optional<String> read(HttpServletRequest request, String name) {
    Cookie[] cookies = request.getCookies();
    if (cookies == null) return Optional.empty();
    String value = null;
    for (Cookie cookie : cookies) {
      if (!name.equals(cookie.getName())) continue;
      if (value != null) return Optional.empty(); // duplicated cookie: ambiguous, ignore both
      value = cookie.getValue();
    }
    return Optional.ofNullable(value);
  }

  /** Browser-session cookie (no Max-Age) carrying the session identifier. */
  public static void writeSession(HttpServletResponse response, String rawId) {
    add(response, base(SESSION, rawId).sameSite("Strict").build());
  }

  public static void clearSession(HttpServletResponse response) {
    add(response, base(SESSION, "").sameSite("Strict").maxAge(0).build());
  }

  /** Short-lived login transaction cookie; Lax so it survives the return from /authorize. */
  public static void writeTransaction(HttpServletResponse response, String txId) {
    add(
        response,
        base(TRANSACTION, txId).sameSite("Lax").maxAge(TRANSACTION_MAX_AGE_SECONDS).build());
  }

  public static void clearTransaction(HttpServletResponse response) {
    add(response, base(TRANSACTION, "").sameSite("Lax").maxAge(0).build());
  }

  private static ResponseCookie.ResponseCookieBuilder base(String name, String value) {
    return ResponseCookie.from(name, value).secure(true).httpOnly(true).path("/");
  }

  private static void add(HttpServletResponse response, ResponseCookie cookie) {
    response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
  }
}
