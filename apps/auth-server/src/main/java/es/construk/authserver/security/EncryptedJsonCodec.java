package es.construk.authserver.security;

import java.nio.charset.StandardCharsets;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

/** Versioned JSON serialization sealed with AES-GCM and bound to its storage key. */
@Component
public final class EncryptedJsonCodec {
  private final ObjectMapper json;
  private final SecretEnvelope envelope;

  public EncryptedJsonCodec(ObjectMapper json, SecretEnvelope envelope) {
    this.json = json;
    this.envelope = envelope;
  }

  public String seal(Object value, String schemaVersion, String context) {
    try {
      return envelope.seal(
          schemaVersion + "\n" + json.writeValueAsString(value),
          java.util.Objects.requireNonNull(context));
    } catch (JacksonException ex) {
      throw new IllegalStateException("Could not serialize shared authentication state", ex);
    }
  }

  public <T> T open(String sealed, String schemaVersion, String context, Class<T> type) {
    String plaintext = envelope.open(sealed, java.util.Objects.requireNonNull(context));
    String expectedPrefix = schemaVersion + "\n";
    if (!plaintext.startsWith(expectedPrefix))
      throw new IllegalStateException("Unsupported shared authentication state version");
    try {
      return json.readValue(plaintext.substring(expectedPrefix.length()), type);
    } catch (JacksonException ex) {
      throw new IllegalStateException("Could not deserialize shared authentication state", ex);
    }
  }
}
