package es.construk.auth.rs.client;

import org.springframework.web.client.HttpStatusCodeException;

/**
 * An error answered by Auth Server: the HTTP status and the stable code of the body ({@code
 * {"error":"role_in_use"}}, {@code too_many_requests}…). The body is not kept: it may name people.
 */
public class AuthServerApiException extends RuntimeException {
  private final int status;
  private final String code;
  private final Long retryAfterSeconds;

  public AuthServerApiException(int status, String code, String message) {
    this(status, code, message, null);
  }

  AuthServerApiException(int status, String code, String message, Long retryAfterSeconds) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }

  static AuthServerApiException from(HttpStatusCodeException ex) {
    int status = ex.getStatusCode().value();
    String code = errorCode(ex.getResponseBodyAsString());
    Long retry = null;
    String header = ex.getResponseHeaders() == null ? null : ex.getResponseHeaders().getFirst("Retry-After");
    if (header != null) {
      try {
        retry = Long.parseLong(header.strip());
      } catch (NumberFormatException ignored) {
        // An HTTP date: callers fall back to their own backoff.
      }
    }
    return new AuthServerApiException(
        status, code, "Auth Server answered " + status + (code == null ? "" : " " + code), retry);
  }

  /** The {@code error} member of a JSON body, if any; no JSON library needed for one string. */
  static String errorCode(String body) {
    if (body == null) return null;
    var m = java.util.regex.Pattern.compile("\"error\"\\s*:\\s*\"([A-Za-z0-9_.\\-]{1,64})\"").matcher(body);
    return m.find() ? m.group(1) : null;
  }

  public int status() {
    return status;
  }

  /** Stable error code of the API, or null when the answer had none. */
  public String code() {
    return code;
  }

  /** Seconds to wait from {@code Retry-After} (429, 503), or null. */
  public Long retryAfterSeconds() {
    return retryAfterSeconds;
  }
}
