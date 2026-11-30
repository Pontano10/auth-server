package es.construk.auth.rs.client;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Checks and headers shared by the Auth Server API clients. */
final class ClientSupport {
  private ClientSupport() {}

  static String requireText(String value, String name) {
    if (value == null || value.isBlank()) throw new IllegalArgumentException(name + " is required");
    return value.strip();
  }

  /** HTTPS issuer (HTTP only on loopback), without query, fragment or trailing slash. */
  static String checkedIssuer(String issuer) {
    String value = requireText(issuer, "issuer");
    while (value.endsWith("/")) value = value.substring(0, value.length() - 1);
    URI uri = URI.create(value);
    String host = uri.getHost();
    boolean loopback =
        "http".equals(uri.getScheme())
            && ("localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host));
    if (!"https".equals(uri.getScheme()) && !loopback)
      throw new IllegalArgumentException("issuer must use https (http only on loopback)");
    if (uri.getQuery() != null || uri.getFragment() != null)
      throw new IllegalArgumentException("issuer must not carry a query or fragment");
    return value;
  }

  /** client_secret_basic: both parts form-encoded first (RFC 6749 §2.3.1). */
  static String basic(String clientId, String clientSecret) {
    String pair =
        URLEncoder.encode(clientId, StandardCharsets.UTF_8)
            + ":"
            + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8);
    return "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
  }
}
