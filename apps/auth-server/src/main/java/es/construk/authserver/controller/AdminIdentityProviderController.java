package es.construk.authserver.controller;

import es.construk.authserver.service.AdminIdentityProviderService;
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
import org.springframework.web.bind.annotation.RestController;

/** External identity providers for federated login; superadministrators only. */
@RestController
@RequestMapping("/admin/superadmin/identity-providers")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminIdentityProviderController {
  private final AdminIdentityProviderService service;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public List<AdminIdentityProviderService.View> list() {
    return service.list();
  }

  @PutMapping("/{slug}")
  public AdminIdentityProviderService.View upsert(
      @PathVariable String slug, @RequestBody AdminIdentityProviderService.Input input) {
    return stepUp.execute("IDENTITY_PROVIDER_UPSERT", () -> service.upsert(slug, input));
  }

  @DeleteMapping("/{slug}")
  public void delete(@PathVariable String slug) {
    stepUp.execute(
        "IDENTITY_PROVIDER_DELETE",
        () -> {
          service.delete(slug);
          return null;
        });
  }
}
