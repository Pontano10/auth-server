package es.construk.authserver.jpa.entity.client;

import java.util.Arrays;

/** OAuth token endpoint client authentication methods registered for an OIDC client. */
public enum ClientAuthMethod {
  CLIENT_SECRET_BASIC("client_secret_basic"),
  CLIENT_SECRET_POST("client_secret_post"),
  PRIVATE_KEY_JWT("private_key_jwt"),
  NONE("none");

  private final String value;

  ClientAuthMethod(String value) {
    this.value = value;
  }

  public String value() {
    return value;
  }

  public static ClientAuthMethod fromValue(String value) {
    if (value == null) throw new IllegalArgumentException("Client authentication method is required");
    return Arrays.stream(values())
        .filter(method -> method.value.equals(value))
        .findFirst()
        .orElseThrow(() -> new IllegalArgumentException("Unsupported client authentication method"));
  }
}
