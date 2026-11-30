package es.construk.authserver.data.config;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

/** What an import does (or did): {@code aplicado} is false for a dry run. */
public record ConfigImportResult(
    boolean aplicado, boolean ok, List<Action> acciones, String error, MfaImpact mfa) {
  public ConfigImportResult {
    acciones = RecordCopies.immutableList(acciones);
  }

  public ConfigImportResult(boolean aplicado, boolean ok, List<Action> acciones, String error) {
    this(aplicado, ok, acciones, error, null);
  }

  /**
   * Accounts the MFA part of the import would leave without a way in (P2.26, same measurement as
   * the MFA view). Present only when the document carries MFA settings. {@code cuentas} lists up
   * to 50 user names, never e-mail addresses; applying needs {@code aceptarAfectadas >= afectadas}
   * and is always refused when it locks you or every superadministrator out of the portal.
   */
  public record MfaImpact(
      int afectadas,
      int yaBloqueadas,
      boolean incluyeTuCuenta,
      boolean teDejaFuera,
      boolean dejaSinSuperadmin,
      int cuentasRevisadas,
      List<String> cuentas,
      String huella) {
    public MfaImpact {
      cuentas = RecordCopies.immutableList(cuentas);
    }
  }

  public record Action(String tipo, String clave, String accion) {}
}
