package es.construk.authserver.controller;

import es.construk.authserver.service.MfaScopePolicyService;
import es.construk.authserver.service.PrivilegedStepUp;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Second-factor policy per scope (global, application, client) and per role, in one place;
 * superadministrators only, with the reinforced confirmation of every other security change.
 */
@RestController
@RequestMapping("/admin/superadmin/mfa-policy")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminMfaPolicyController {
  private final MfaScopePolicyService service;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public MfaScopePolicyService.ScopeView view(
      @RequestParam String scope, @RequestParam(required = false) String code) {
    return service.view(scope, code);
  }

  @PutMapping
  public MfaScopePolicyService.ScopeView update(
      @RequestParam String scope,
      @RequestParam(required = false) String code,
      @RequestBody MfaScopePolicyService.Setting in) {
    return stepUp.execute("MFA_POLICY_SET", () -> service.update(scope, code, in));
  }

  @DeleteMapping
  public void clear(@RequestParam String scope, @RequestParam String code) {
    stepUp.execute(
        "MFA_POLICY_CLEARED",
        () -> {
          service.clear(scope, code);
          return null;
        });
  }

  @GetMapping("/roles")
  public List<MfaScopePolicyService.RoleView> roles() {
    return service.roles();
  }

  @PutMapping("/roles/{role}")
  public List<MfaScopePolicyService.RoleView> updateRole(
      @PathVariable String role, @RequestBody MfaScopePolicyService.Setting in) {
    return stepUp.execute("MFA_ROLE_POLICY_SET", () -> service.updateRole(role, in));
  }
}
