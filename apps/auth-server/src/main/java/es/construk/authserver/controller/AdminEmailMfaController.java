package es.construk.authserver.controller;

import es.construk.authserver.service.AdminEmailMfaService;
import es.construk.authserver.service.PrivilegedStepUp;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Per application and per client switches of the mailed code as second factor (ASVS 6.3.6); superadministrators only. */
@RestController
@RequestMapping("/admin/superadmin/email-mfa/overrides")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminEmailMfaController {
  private final AdminEmailMfaService service;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public List<AdminEmailMfaService.Override> list() {
    return service.list();
  }

  @PutMapping
  public AdminEmailMfaService.Override upsert(@RequestBody AdminEmailMfaService.Override in) {
    return stepUp.execute("EMAIL_MFA_SCOPE_SET", () -> service.upsert(in));
  }

  @DeleteMapping
  public void delete(@RequestParam String scope, @RequestParam String code) {
    stepUp.execute(
        "EMAIL_MFA_SCOPE_CLEARED",
        () -> {
          service.delete(scope, code);
          return null;
        });
  }
}
