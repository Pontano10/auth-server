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

  @GetMapping("/superadmin/keys")
  public List<KeyResponse> listKeys() {
    return adminKeyService.listKeys().stream()
        .map(
            k ->
                new KeyResponse(
                    k.getKid(), k.getAlg(), k.isActive(), k.isPublished(), k.getCreatedAt()))
        .toList();
  }

  @PostMapping("/superadmin/keys")
  public KeyResponse create(@Valid @RequestBody KeyCreateRequest request) {
    var k = adminKeyService.create(request);
    return new KeyResponse(k.getKid(), k.getAlg(), k.isActive(), k.isPublished(), k.getCreatedAt());
  }

  @PutMapping("/superadmin/keys/{kid}/active")
  public void setActive(@PathVariable String kid) {
    adminKeyService.setActive(kid);
  }

  @PutMapping("/superadmin/keys/{kid}/published")
  public void setPublished(
      @PathVariable String kid, @Valid @RequestBody KeyPublishedUpdateRequest request) {
    adminKeyService.setPublished(kid, request.published());
  }

  @PostMapping("/superadmin/keys/encrypt-existing")
  public Map<String, Integer> encryptExisting() {
    return Map.of("encrypted", adminKeyService.encryptExistingPrivateKeys());
  }
}
