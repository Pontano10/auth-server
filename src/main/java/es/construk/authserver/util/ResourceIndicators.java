package es.construk.authserver.util;

import es.construk.authserver.exception.OAuthJsonException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Map;

/** Validation for the server's RFC 8707 single-resource profile. */
public final class ResourceIndicators {
  /** The configured audience and grant columns are limited to 255 characters. */
  public static final int MAX_RESOURCE_LENGTH = 255;

  private ResourceIndicators() {}

  /** Reads one optional form/query parameter; repeated values are outside this profile. */
  public static String single(Map<String, String[]> parameters) {
    return validate(singleRaw(parameters));
  }

  /** Keeps the raw value so an authorization endpoint can validate the client redirect first. */
  public static String singleRaw(Map<String, String[]> parameters) {
    if (!parameters.containsKey("resource")) return null;
    String[] values = parameters.get("resource");
    if (values == null || values.length != 1)
      throw new OAuthJsonException("invalid_request");
    if (values[0] == null) throw invalidTarget();
    return values[0];
  }

  /** Requires an absolute RFC 3986 URI without a fragment and preserves its exact spelling. */
  public static String validate(String resource) {
    if (resource == null) return null;
    if (resource.isEmpty()
        || resource.length() > MAX_RESOURCE_LENGTH
        || resource.chars().anyMatch(character -> character <= 0x20 || character >= 0x7f))
      throw invalidTarget();
    try {
      URI uri = new URI(resource);
      if (!uri.isAbsolute() || uri.getRawFragment() != null) throw invalidTarget();
      return resource;
    } catch (URISyntaxException exception) {
      throw invalidTarget();
    }
  }

  private static OAuthJsonException invalidTarget() {
    return new OAuthJsonException("invalid_target");
  }
}
