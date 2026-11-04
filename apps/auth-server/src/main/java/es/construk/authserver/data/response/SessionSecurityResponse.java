package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

/**
 * Seguridad de sesión de un nivel con sus valores efectivos (cliente, si no aplicación, si no
 * global), el nivel L0 a L3 estimado y qué cambiar para subir al siguiente.
 */
public record SessionSecurityResponse(
    String scope,
    Integer ownMaxSeconds,
    Integer ownIdleSeconds,
    int effectiveMaxSeconds,
    String maxSource,
    int enforcedMaxSeconds,
    int effectiveIdleSeconds,
    String idleSource,
    String level,
    String nextLevel,
    List<String> improvements,
    List<String> warnings) {
  public SessionSecurityResponse {
    improvements = RecordCopies.immutableList(improvements);
    warnings = RecordCopies.immutableList(warnings);
  }
}
