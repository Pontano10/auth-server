package es.construk.authserver.data.config;

import es.construk.authserver.data.RecordCopies;
import jakarta.validation.constraints.NotNull;
import java.util.Map;

/**
 * A configuration document plus, optionally, the secrets of new confidential clients keyed by
 * client_id. Existing clients keep their current secret.
 */
public record ConfigImportRequest(
    @NotNull ConfigDocument documento, Map<String, String> secretos) {
  public ConfigImportRequest {
    secretos = RecordCopies.immutableMap(secretos);
  }
}
