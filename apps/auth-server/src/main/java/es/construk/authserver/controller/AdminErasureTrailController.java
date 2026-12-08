package es.construk.authserver.controller;

import es.construk.authserver.service.AppManagementAccessService;
import es.construk.authserver.service.ErasureTrailService;
import es.construk.authserver.service.PrivilegedStepUp;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * AR-8: rastro de las cuentas borradas, retención por incidente y peticiones de borrado, para
 * quien administra la aplicación (o la superadministración con {@code GLOBAL}). Cada consulta y
 * exportación queda en la auditoría. La política de la aplicación solo la cambia la
 * superadministración, con un inicio de sesión reciente.
 */
@RestController
@RequestMapping("/admin/apps/{appCode}")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminErasureTrailController {
  private final ErasureTrailService trail;
  private final AppManagementAccessService access;
  private final PrivilegedStepUp stepUp;

  public record ReasonRequest(String reason) {}

  public record ResolveRequest(String status, String note) {}

  @GetMapping("/erasure-policy")
  public ErasureTrailService.Policy policy(@PathVariable String appCode) {
    access.requireCanManageApp(appCode);
    return trail.policy(appCode);
  }

  @PutMapping("/erasure-policy")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public ErasureTrailService.Policy setPolicy(
      @PathVariable String appCode, @RequestBody ErasureTrailService.PolicyRequest request) {
    return stepUp.execute("ERASURE_POLICY_SET", () -> trail.setPolicy(appCode, request));
  }

  @GetMapping("/erased-accounts")
  public List<Map<String, Object>> erased(@PathVariable String appCode) {
    access.requireCanManageApp(appCode);
    return trail.erasedAccounts(appCode);
  }

  @GetMapping("/erased-accounts/{userId}")
  public Map<String, Object> detail(
      @PathVariable String appCode,
      @PathVariable String userId,
      @RequestParam(defaultValue = "0") int offset,
      @RequestParam(defaultValue = "100") int limit) {
    access.requireCanManageApp(appCode);
    return trail.detail(appCode, userId, offset, limit);
  }

  /** Una parte de la exportación: el texto exacto en {@code content} y su SHA-256. */
  @GetMapping("/trail/{userId}/export")
  public ResponseEntity<ErasureTrailService.Export> export(
      @PathVariable String appCode,
      @PathVariable String userId,
      @RequestParam(defaultValue = "0") int offset,
      @RequestParam(defaultValue = "100") int limit) {
    access.requireCanManageApp(appCode);
    var export = trail.export(appCode, userId, offset, limit);
    return ResponseEntity.ok()
        .contentType(MediaType.APPLICATION_JSON)
        .header(HttpHeaders.CACHE_CONTROL, "no-store")
        .header("X-Trail-SHA256", export.sha256())
        .body(export);
  }

  @GetMapping("/trail-holds")
  public List<Map<String, Object>> holds(@PathVariable String appCode) {
    access.requireCanManageApp(appCode);
    return trail.holds(appCode);
  }

  @PostMapping("/trail-holds")
  public Map<String, Object> hold(
      @PathVariable String appCode, @RequestBody ErasureTrailService.HoldRequest request) {
    access.requireCanManageApp(appCode);
    return stepUp.execute("TRAIL_HOLD", () -> trail.hold(appCode, request));
  }

  @PostMapping("/trail-holds/{holdId}/release")
  public Map<String, Object> release(
      @PathVariable String appCode,
      @PathVariable String holdId,
      @RequestBody(required = false) ReasonRequest request) {
    access.requireCanManageApp(appCode);
    return stepUp.execute(
        "TRAIL_RELEASE",
        () -> trail.release(appCode, holdId, request == null ? null : request.reason()));
  }

  @GetMapping("/erasure-requests")
  public List<Map<String, Object>> requests(@PathVariable String appCode) {
    access.requireCanManageApp(appCode);
    return trail.requests(appCode);
  }

  @PostMapping("/erasure-requests/{requestId}/resolve")
  public Map<String, Object> resolve(
      @PathVariable String appCode,
      @PathVariable String requestId,
      @RequestBody ResolveRequest request) {
    access.requireCanManageApp(appCode);
    return trail.resolveRequest(
        appCode, requestId, request == null ? null : request.status(), request == null ? null : request.note());
  }
}
