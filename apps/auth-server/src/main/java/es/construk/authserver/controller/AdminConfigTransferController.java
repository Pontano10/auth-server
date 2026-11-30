package es.construk.authserver.controller;

import es.construk.authserver.data.config.ConfigDocument;
import es.construk.authserver.data.config.ConfigImportRequest;
import es.construk.authserver.data.config.ConfigImportResult;
import es.construk.authserver.service.ConfigTransferService;
import es.construk.authserver.service.MfaPolicyImpactService;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import es.construk.authserver.service.PrivilegedStepUp;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Export and import of app configuration (superadmin only). */
@RestController
@RequestMapping("/admin/superadmin/config")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminConfigTransferController {

  private final ConfigTransferService configTransfer;
  private final PrivilegedStepUp stepUp;

  /** All apps, or just one with {@code ?app=CODE}. */
  @GetMapping("/export")
  public ConfigDocument export(@RequestParam(name = "app", required = false) String app) {
    return configTransfer.export(app == null || app.isBlank() ? null : app.trim());
  }

  /** {@code ?aplicar=true} writes the changes (with step-up); otherwise it only reports them. */
  @PostMapping("/import")
  public ConfigImportResult importConfig(
      @Valid @RequestBody ConfigImportRequest request,
      @RequestParam(name = "aplicar", defaultValue = "false") boolean aplicar,
      @RequestParam(name = "aceptarAfectadas", required = false) Integer aceptarAfectadas,
      @RequestParam(name = "huellaAfectadas", required = false) String huellaAfectadas) {
    if (!aplicar)
      return configTransfer.importConfig(request.documento(), request.secretos(), false);
    return stepUp.execute(
        "CONFIG_IMPORT",
        () ->
            configTransfer.importConfig(
                request.documento(), request.secretos(), true, aceptarAfectadas, huellaAfectadas));
  }

  /**
   * Nothing was imported: the MFA part would leave accounts without a way in (P2.26). The body
   * carries the same summary as the dry run so the portal can ask for confirmation.
   */
  @ExceptionHandler(MfaPolicyImpactService.ImpactConflict.class)
  public ResponseEntity<Map<String, Object>> conflict(MfaPolicyImpactService.ImpactConflict ex) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("error", ex.code());
    body.put(
        "message",
        "mfa_policy_affects_accounts".equals(ex.code())
            ? ex.impact().affected()
                + " cuentas no podrían entrar con los métodos que tienen. Revisa la vista previa"
                + " de la importación y confirma ese número."
            : ex.getReason());
    body.put("mfa", ConfigTransferService.mfaSummary(ex.impact()));
    return ResponseEntity.status(HttpStatus.CONFLICT).body(body);
  }
}
