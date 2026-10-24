package es.construk.authserver.util;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Redirect values must be checked against the client's exact registered URI before use. */
public final class OAuthUris {
  private OAuthUris() {}

  public static boolean isSafeRedirect(String value) {
    if (value == null || value.length() > 512 || value.chars().anyMatch(Character::isISOControl))
      return false;
    try {
      URI uri = URI.create(value);
      if (!uri.isAbsolute() || uri.getRawFragment() != null || uri.getRawUserInfo() != null)
        return false;
      String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
      if ("https".equals(scheme)) return uri.getHost() != null;
      if ("http".equals(scheme)) {
        return "localhost".equalsIgnoreCase(uri.getHost())
            || "127.0.0.1".equals(uri.getHost())
            || "[::1]".equals(uri.getHost());
      }
      // RFC 8252 private-use schemes are based on a reversed domain name.
      return scheme.contains(".") && !uri.isOpaque();
    } catch (IllegalArgumentException ex) {
      return false;
    }
  }

  public static URI response(String redirectUri, String parameter, String value, String state) {
    StringBuilder result = new StringBuilder(redirectUri);
    result.append(redirectUri.contains("?") ? "&" : "?");
    result.append(parameter).append('=').append(encode(value));
    if (state != null) result.append("&state=").append(encode(state));
    return URI.create(result.toString());
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
  }
}
