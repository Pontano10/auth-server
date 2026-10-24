package es.construk.authserver.controller;

import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.data.request.KeyPublishedUpdateRequest;
import es.construk.authserver.data.response.KeyResponse;
import es.construk.authserver.service.AdminKeyService;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminKeyController {
  private final AdminKeyService adminKeyService;
  private final es.construk.authserver.service.PrivilegedStepUp stepUp;

  @GetMapping("/superadmin/keys")
  public List<KeyResponse> listKeys() {
    return adminKeyService.listKeys().stream()
        .map(this::toResponse)
        .toList();
  }

  @PostMapping("/superadmin/keys")
  public KeyResponse create(@Valid @RequestBody KeyCreateRequest request) {
    return stepUp.execute(
        "KEY_CREATE", () -> toResponse(adminKeyService.create(request)));
  }

  private KeyResponse toResponse(es.construk.authserver.jpa.entity.Key k) {
    return new KeyResponse(
        k.getKid(),
        k.getAlg(),
        k.isActive(),
        k.isPublished(),
        k.getCreatedAt(),
        k.getDeactivatedAt(),
        adminKeyService.retirableAt(k));
  }

  @PutMapping("/superadmin/keys/{kid}/active")
  public void setActive(@PathVariable String kid) {
    stepUp.execute(
        "KEY_ACTIVATE",
        () -> {
          adminKeyService.setActive(kid);
          return null;
        });
  }

  @PutMapping("/superadmin/keys/{kid}/published")
  public void setPublished(
      @PathVariable String kid, @Valid @RequestBody KeyPublishedUpdateRequest request) {
    stepUp.execute(
        "KEY_PUBLISH",
        () -> {
          adminKeyService.setPublished(kid, request.published());
          return null;
        });
  }

  /** Also rewraps keys sealed with a previous key encryption key after a KEK rotation (OPS-03). */
  @PostMapping({"/superadmin/keys/encrypt-existing", "/superadmin/keys/rewrap"})
  public Map<String, Integer> encryptExisting() {
    return stepUp.execute(
        "KEY_ENCRYPT_EXISTING",
        () -> Map.of("encrypted", adminKeyService.encryptExistingPrivateKeys()));
  }
}
