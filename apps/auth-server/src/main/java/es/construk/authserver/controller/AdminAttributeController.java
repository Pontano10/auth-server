package es.construk.authserver.controller;

import es.construk.authserver.service.AdminAttributeService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** Custom attributes of an app and their values per user, for the app's administrators. */
@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminAttributeController {
  public record DefinitionRequest(String key, String label, String type) {}

  public record ValueRequest(String value) {}

  private final AdminAttributeService attributes;

  @GetMapping("/apps/{appCode}/attributes")
  public List<AdminAttributeService.Definition> definitions(@PathVariable String appCode) {
    return attributes.definitions(appCode);
  }

  @PostMapping("/apps/{appCode}/attributes")
  public AdminAttributeService.Definition create(
      @PathVariable String appCode, @RequestBody DefinitionRequest request) {
    return attributes.create(appCode, request.key(), request.label(), request.type());
  }

  @PutMapping("/apps/{appCode}/attributes/{id}")
  public AdminAttributeService.Definition rename(
      @PathVariable String appCode, @PathVariable Long id, @RequestBody DefinitionRequest request) {
    return attributes.rename(appCode, id, request.label());
  }

  @DeleteMapping("/apps/{appCode}/attributes/{id}")
  public void delete(@PathVariable String appCode, @PathVariable Long id) {
    attributes.delete(appCode, id);
  }

  @GetMapping("/users/{userId}/attributes")
  public List<AdminAttributeService.Value> forUser(@PathVariable String userId) {
    return attributes.forUser(userId);
  }

  @PutMapping("/users/{userId}/attributes/{defId}")
  public AdminAttributeService.Value set(
      @PathVariable String userId, @PathVariable Long defId, @RequestBody ValueRequest request) {
    return attributes.set(userId, defId, request.value());
  }
}
