package es.construk.authserver.controller;

import es.construk.authserver.service.AdminSelfRegistrationService;
import es.construk.authserver.service.AppManagementAccessService;
import es.construk.authserver.service.PrivilegedStepUp;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/** Registro abierto por aplicación (P2.13): solo superadministrador, con step-up al escribir. */
@RestController
@RequestMapping("/admin/apps/{appCode}/self-registration")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminAppSelfRegistrationController {
  public record Config(boolean enabled, String defaultRole, String termsVersion, String termsUrl) {}

  private final AdminSelfRegistrationService service;
  private final AppManagementAccessService access;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public AdminSelfRegistrationService.View get(@PathVariable String appCode) {
    access.requireCanManageApp(appCode);
    return service.get(appCode);
  }

  @PutMapping
  public AdminSelfRegistrationService.View put(@PathVariable String appCode, @RequestBody Config body) {
    access.requireCanManageApp(appCode);
    return stepUp.execute(
        "ADMIN_APP_SELF_REGISTRATION",
        () ->
            service.configure(
                appCode, body.enabled(), body.defaultRole(), body.termsVersion(), body.termsUrl()));
  }
}
