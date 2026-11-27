package es.construk.authserver.controller;

import es.construk.authserver.service.LoginMethodPolicyService;
import es.construk.authserver.service.PrivilegedStepUp;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Sign-in methods per scope (global, application, client): which ones each login page offers and
 * which one it shows first. Superadministrators only, with the reinforced confirmation of every
 * other security change.
 */
@RestController
@RequestMapping("/admin/superadmin/login-methods")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminLoginMethodsController {
  private final LoginMethodPolicyService service;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public LoginMethodPolicyService.ScopeView view(
      @RequestParam String scope, @RequestParam(required = false) String code) {
    return service.view(scope, code);
  }

  @PutMapping
  public LoginMethodPolicyService.ScopeView update(
      @RequestParam String scope,
      @RequestParam(required = false) String code,
      @RequestBody LoginMethodPolicyService.Setting in) {
    return stepUp.execute("LOGIN_METHODS_SET", () -> service.update(scope, code, in));
  }

  @DeleteMapping
  public void clear(@RequestParam String scope, @RequestParam String code) {
    stepUp.execute(
        "LOGIN_METHODS_CLEARED",
        () -> {
          service.clear(scope, code);
          return null;
        });
  }
}
