package es.construk.authserver.data.config;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

/** What an import does (or did): {@code aplicado} is false for a dry run. */
public record ConfigImportResult(
    boolean aplicado, boolean ok, List<Action> acciones, String error) {
  public ConfigImportResult {
    acciones = RecordCopies.immutableList(acciones);
  }

  public record Action(String tipo, String clave, String accion) {}
}
