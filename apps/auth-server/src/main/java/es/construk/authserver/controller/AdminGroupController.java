package es.construk.authserver.controller;

import es.construk.authserver.service.GroupService;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/** Groups of users: members, inherited roles and attributes exposed to client apps. */
@RestController
@RequestMapping("/admin/groups")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminGroupController {
  public record GroupRequest(String slug, String name, Boolean enabled) {}

  public record MemberRequest(String username) {}

  public record GroupAdminRequest(boolean admin) {}

  public record RoleRequest(String appCode, String name) {}

  public record ValueRequest(String value) {}

  private final GroupService groups;

  @GetMapping
  public List<GroupService.Summary> list() {
    return groups.list();
  }

  @PostMapping
  public GroupService.Detail create(@RequestBody GroupRequest request) {
    return groups.create(request.slug(), request.name());
  }

  @GetMapping("/{id}")
  public GroupService.Detail detail(@PathVariable Long id) {
    return groups.detail(id);
  }

  @PutMapping("/{id}")
  public GroupService.Detail update(@PathVariable Long id, @RequestBody GroupRequest request) {
    return groups.update(id, request.name(), request.enabled());
  }

  @DeleteMapping("/{id}")
  public void delete(@PathVariable Long id) {
    groups.delete(id);
  }

  @PostMapping("/{id}/members")
  public GroupService.Detail addMember(@PathVariable Long id, @RequestBody MemberRequest request) {
    return groups.addMember(id, request.username());
  }

  @DeleteMapping("/{id}/members/{userId}")
  public GroupService.Detail removeMember(@PathVariable Long id, @PathVariable String userId) {
    return groups.removeMember(id, userId);
  }

  @PutMapping("/{id}/members/{userId}/admin")
  public GroupService.Detail setAdmin(
      @PathVariable Long id, @PathVariable String userId, @RequestBody GroupAdminRequest request) {
    return groups.setGroupAdmin(id, userId, request.admin());
  }

  @PostMapping("/{id}/roles")
  public GroupService.Detail addRole(@PathVariable Long id, @RequestBody RoleRequest request) {
    return groups.addRole(id, request.appCode(), request.name());
  }

  @DeleteMapping("/{id}/roles/{appCode}/{name}")
  public GroupService.Detail removeRole(
      @PathVariable Long id, @PathVariable String appCode, @PathVariable String name) {
    return groups.removeRole(id, appCode, name);
  }

  @PutMapping("/{id}/attributes/{defId}")
  public GroupService.Detail setAttribute(
      @PathVariable Long id, @PathVariable Long defId, @RequestBody ValueRequest request) {
    return groups.setAttribute(id, defId, request.value());
  }
}
