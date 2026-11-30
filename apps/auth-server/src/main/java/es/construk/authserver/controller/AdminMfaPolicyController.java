package es.construk.authserver.controller;

import es.construk.authserver.service.MfaPolicyImpactService;
import es.construk.authserver.service.MfaScopePolicyService;
import es.construk.authserver.service.PrivilegedStepUp;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Second-factor policy per scope (global, application, client) and per role, in one place;
 * superadministrators only, with the reinforced confirmation of every other security change.
 *
 * <p>P2.25-B: each change can be previewed ({@code POST …/impact}) to see the accounts it would
 * leave without an accepted method; saving such a change needs {@code acceptAffected} with at
 * least that number, and is answered 409 with the list otherwise.
 */
@RestController
@RequestMapping("/admin/superadmin/mfa-policy")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminMfaPolicyController {
  private final MfaScopePolicyService service;
  private final PrivilegedStepUp stepUp;
  private final MfaPolicyImpactService impact;

  @GetMapping
  public MfaScopePolicyService.ScopeView view(
      @RequestParam String scope, @RequestParam(required = false) String code) {
    return service.view(scope, code);
  }

  @PutMapping
  public MfaScopePolicyService.ScopeView update(
      @RequestParam String scope,
      @RequestParam(required = false) String code,
      @RequestBody MfaScopePolicyService.Setting in,
      @RequestParam(required = false) Integer acceptAffected,
      @RequestParam(required = false) String acceptFingerprint) {
    return stepUp.execute(
        "MFA_POLICY_SET",
        () -> impact.updateScope(scope, code, in, acceptAffected, acceptFingerprint));
  }

  @DeleteMapping
  public void clear(
      @RequestParam String scope,
      @RequestParam String code,
      @RequestParam(required = false) Integer acceptAffected,
      @RequestParam(required = false) String acceptFingerprint) {
    stepUp.execute(
        "MFA_POLICY_CLEARED",
        () -> {
          impact.clearScope(scope, code, acceptAffected, acceptFingerprint);
          return null;
        });
  }

  /** What saving this setting (or, with {@code clear}, inheriting everything) would cause. */
  @PostMapping("/impact")
  public MfaPolicyImpactService.Impact preview(
      @RequestParam String scope,
      @RequestParam(required = false) String code,
      @RequestParam(defaultValue = "false") boolean clear,
      @RequestBody(required = false) MfaScopePolicyService.Setting in) {
    if (clear) return impact.previewClear(scope, code);
    return impact.previewScope(
        scope, code, in == null ? new MfaScopePolicyService.Setting(null, null, null, null) : in);
  }

  @GetMapping("/roles")
  public List<MfaScopePolicyService.RoleView> roles() {
    return service.roles();
  }

  @PutMapping("/roles/{role}")
  public List<MfaScopePolicyService.RoleView> updateRole(
      @PathVariable String role,
      @RequestBody MfaScopePolicyService.Setting in,
      @RequestParam(required = false) Integer acceptAffected,
      @RequestParam(required = false) String acceptFingerprint) {
    return stepUp.execute(
        "MFA_ROLE_POLICY_SET",
        () -> impact.updateRole(role, in, acceptAffected, acceptFingerprint));
  }

  @PostMapping("/roles/{role}/impact")
  public MfaPolicyImpactService.Impact previewRole(
      @PathVariable String role, @RequestBody MfaScopePolicyService.Setting in) {
    return impact.previewRole(role, in);
  }

  /** Nothing was saved: the answer carries who would be left out and why. */
  @ExceptionHandler(MfaPolicyImpactService.ImpactConflict.class)
  public ResponseEntity<Map<String, Object>> conflict(MfaPolicyImpactService.ImpactConflict ex) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("error", ex.code());
    body.put("message", ex.getMessage());
    body.put("impact", ex.impact());
    return ResponseEntity.status(HttpStatus.CONFLICT).body(body);
  }
}
