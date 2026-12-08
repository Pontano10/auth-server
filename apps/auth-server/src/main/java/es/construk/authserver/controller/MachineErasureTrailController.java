package es.construk.authserver.controller;

import es.construk.authserver.service.ErasureTrailService;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * AR-8 por máquina (scope {@code users.trail}): la aplicación consulta y exporta el rastro que
 * conserva de sus cuentas borradas, retiene el de un incidente y atiende las peticiones de
 * borrado. Solo lo de su propia aplicación; cada consulta queda en la auditoría con el cliente
 * como autor.
 */
@RestController
@RequestMapping("/provision/apps/{appCode}")
@RequiredArgsConstructor
@PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.trail')")
public class MachineErasureTrailController {
  private final ErasureTrailService trail;
  private final es.construk.authserver.web.MachineWriteLimiter limiter;

  @GetMapping("/erasure-policy")
  public ErasureTrailService.Policy policy(@PathVariable String appCode) {
    return trail.policy(appCode);
  }

  @GetMapping("/erased-accounts")
  public List<Map<String, Object>> erased(@PathVariable String appCode) {
    return trail.erasedAccounts(appCode);
  }

  @GetMapping("/erased-accounts/{userId}")
  public Map<String, Object> detail(
      @PathVariable String appCode,
      @PathVariable String userId,
      @RequestParam(defaultValue = "0") int offset,
      @RequestParam(defaultValue = "100") int limit) {
    return trail.detail(appCode, userId, offset, limit);
  }

  @GetMapping("/trail/{userId}/export")
  public ResponseEntity<ErasureTrailService.Export> export(
      @PathVariable String appCode,
      @PathVariable String userId,
      @RequestParam(defaultValue = "0") int offset,
      @RequestParam(defaultValue = "1000") int limit) {
    var export = trail.export(appCode, userId, offset, limit);
    return ResponseEntity.ok()
        .contentType(MediaType.APPLICATION_JSON)
        .header(HttpHeaders.CACHE_CONTROL, "no-store")
        .header("X-Trail-SHA256", export.sha256())
        .body(export);
  }

  @GetMapping("/trail-holds")
  public List<Map<String, Object>> holds(@PathVariable String appCode) {
    return trail.holds(appCode);
  }

  @PostMapping("/trail-holds")
  public ResponseEntity<Map<String, Object>> hold(
      @PathVariable String appCode,
      @RequestBody ErasureTrailService.HoldRequest request,
      Authentication auth) {
    return limiter.run(auth, appCode, () -> ResponseEntity.status(201).body(trail.hold(appCode, request)));
  }

  @PostMapping("/trail-holds/{holdId}/release")
  public ResponseEntity<Map<String, Object>> release(
      @PathVariable String appCode,
      @PathVariable String holdId,
      @RequestBody(required = false) AdminErasureTrailController.ReasonRequest request,
      Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () ->
            ResponseEntity.ok(
                trail.release(appCode, holdId, request == null ? null : request.reason())));
  }

  @GetMapping("/erasure-requests")
  public List<Map<String, Object>> requests(@PathVariable String appCode) {
    return trail.requests(appCode);
  }

  @PostMapping("/erasure-requests/{requestId}/resolve")
  public ResponseEntity<Map<String, Object>> resolve(
      @PathVariable String appCode,
      @PathVariable String requestId,
      @RequestBody AdminErasureTrailController.ResolveRequest request,
      Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () ->
            ResponseEntity.ok(
                trail.resolveRequest(
                    appCode,
                    requestId,
                    request == null ? null : request.status(),
                    request == null ? null : request.note())));
  }
}
