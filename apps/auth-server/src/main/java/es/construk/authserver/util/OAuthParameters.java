package es.construk.authserver.util;

import es.construk.authserver.exception.OAuthJsonException;
import java.util.Map;

/** OAuth treats an exactly empty parameter as omitted; credential contents are never trimmed. */
public final class OAuthParameters {
  private OAuthParameters() {}

  public static String optional(String value) {
    return value == null || value.isEmpty() ? null : value;
  }

  public static String required(String value) {
    String normalized = optional(value);
    if (normalized == null) throw new OAuthJsonException("invalid_request");
    return normalized;
  }

  public static String single(Map<String, String[]> parameters, String name) {
    String[] values = parameters.get(name);
    if (values == null) return null;
    if (values.length != 1) throw new OAuthJsonException("invalid_request");
    return optional(values[0]);
  }
}
