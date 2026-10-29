package es.construk.authserver.util;

import java.net.URI;

/** Validation for exact HTTPS client ID metadata document URLs. */
public final class OAuthClientIdMetadataUrls {
  private OAuthClientIdMetadataUrls() {}

  public static boolean isValid(String value) {
    if (value == null
        || value.length() > 100
        || value.isBlank()
        || value.chars().anyMatch(Character::isISOControl)) return false;
    try {
      URI uri = URI.create(value);
      return "https".equalsIgnoreCase(uri.getScheme())
          && uri.getHost() != null
          && uri.getRawUserInfo() == null
          && uri.getRawFragment() == null
          && uri.getRawQuery() == null
          && uri.getRawPath() != null
          && !uri.getRawPath().isBlank()
          && !"/".equals(uri.getRawPath());
    } catch (IllegalArgumentException ex) {
      return false;
    }
  }
}
