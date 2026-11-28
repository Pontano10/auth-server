package es.construk.authserver.controller;

import es.construk.authserver.service.AdminAppWebhookService;
import es.construk.authserver.service.AppManagementAccessService;
import es.construk.authserver.service.PrivilegedStepUp;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/** Webhook de eventos de usuario por aplicación (P2.14): solo superadministrador, con step-up. */
@RestController
@RequestMapping("/admin/apps/{appCode}/webhook")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminAppWebhookController {
  /** {@code roleEvents} es opcional (P2.27): si no llega, se conserva. */
  public record Config(boolean enabled, String url, Boolean roleEvents) {}

  private final AdminAppWebhookService service;
  private final AppManagementAccessService access;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public AdminAppWebhookService.View get(@PathVariable String appCode) {
    access.requireCanManageApp(appCode);
    return service.get(appCode);
  }

  @PutMapping
  public AdminAppWebhookService.View put(@PathVariable String appCode, @RequestBody Config body) {
    access.requireCanManageApp(appCode);
    return stepUp.execute(
        "ADMIN_APP_WEBHOOK", () -> service.configure(appCode, body.enabled(), body.url(), body.roleEvents()));
  }

  @PostMapping("/rotate-secret")
  public AdminAppWebhookService.Rotated rotate(@PathVariable String appCode) {
    access.requireCanManageApp(appCode);
    return stepUp.execute("ADMIN_APP_WEBHOOK_SECRET", () -> service.rotate(appCode));
  }
}
