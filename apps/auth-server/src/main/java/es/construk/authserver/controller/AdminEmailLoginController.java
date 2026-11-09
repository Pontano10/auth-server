package es.construk.authserver.controller;

import es.construk.authserver.service.AdminEmailLoginService;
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

/** Per application and per client switches of the e-mail login; superadministrators only. */
@RestController
@RequestMapping("/admin/superadmin/email-login/overrides")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminEmailLoginController {
  private final AdminEmailLoginService service;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public List<AdminEmailLoginService.Override> list() {
    return service.list();
  }

  @PutMapping
  public AdminEmailLoginService.Override upsert(@RequestBody AdminEmailLoginService.Override in) {
    return stepUp.execute("EMAIL_LOGIN_SCOPE_SET", () -> service.upsert(in));
  }

  @DeleteMapping
  public void delete(@RequestParam String scope, @RequestParam String code) {
    stepUp.execute(
        "EMAIL_LOGIN_SCOPE_CLEARED",
        () -> {
          service.delete(scope, code);
          return null;
        });
  }
}
