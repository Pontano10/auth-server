package es.construk.authserver.controller;

import es.construk.authserver.service.GroupService;
import es.construk.authserver.service.PrivilegedStepUp;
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

  public record OwnerRequest(String appCode) {}

  private final GroupService groups;
  private final PrivilegedStepUp stepUp;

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
    return stepUp.execute(
        "GROUP_UPDATE", () -> groups.update(id, request.name(), request.enabled()));
  }

  /** P2.23: the app whose machine client may manage the group; empty removes it. */
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  @PutMapping("/{id}/owner")
  public GroupService.Detail setOwner(@PathVariable Long id, @RequestBody OwnerRequest request) {
    return stepUp.execute("GROUP_OWNER_SET", () -> groups.setOwner(id, request.appCode()));
  }

  @DeleteMapping("/{id}")
  public void delete(@PathVariable Long id) {
    stepUp.execute(
        "GROUP_DELETE",
        () -> {
          groups.delete(id);
          return null;
        });
  }

  @PostMapping("/{id}/members")
  public GroupService.Detail addMember(@PathVariable Long id, @RequestBody MemberRequest request) {
    return stepUp.execute("GROUP_MEMBER_ADD", () -> groups.addMember(id, request.username()));
  }

  @DeleteMapping("/{id}/members/{userId}")
  public GroupService.Detail removeMember(@PathVariable Long id, @PathVariable String userId) {
    return stepUp.execute("GROUP_MEMBER_REMOVE", () -> groups.removeMember(id, userId));
  }

  @PutMapping("/{id}/members/{userId}/admin")
  public GroupService.Detail setAdmin(
      @PathVariable Long id, @PathVariable String userId, @RequestBody GroupAdminRequest request) {
    return stepUp.execute(
        "GROUP_ADMIN_SET", () -> groups.setGroupAdmin(id, userId, request.admin()));
  }

  @PostMapping("/{id}/roles")
  public GroupService.Detail addRole(@PathVariable Long id, @RequestBody RoleRequest request) {
    return stepUp.execute(
        "GROUP_ROLE_ADD", () -> groups.addRole(id, request.appCode(), request.name()));
  }

  @DeleteMapping("/{id}/roles/{appCode}/{name}")
  public GroupService.Detail removeRole(
      @PathVariable Long id, @PathVariable String appCode, @PathVariable String name) {
    return stepUp.execute("GROUP_ROLE_REMOVE", () -> groups.removeRole(id, appCode, name));
  }

  @PutMapping("/{id}/attributes/{defId}")
  public GroupService.Detail setAttribute(
      @PathVariable Long id, @PathVariable Long defId, @RequestBody ValueRequest request) {
    return stepUp.execute(
        "GROUP_ATTRIBUTE_SET", () -> groups.setAttribute(id, defId, request.value()));
  }
}
