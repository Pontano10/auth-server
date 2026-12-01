package es.construk.authserver.controller;

import es.construk.authserver.service.InvitationService;
import es.construk.authserver.service.MachineAdminService;
import es.construk.authserver.service.RoleCatalogService;
import es.construk.authserver.web.MachineWriteLimiter;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

/**
 * API de administración por máquina (P2.23): un cliente {@code client_credentials} de una
 * aplicación gestiona personas y grupos de esa aplicación, con un scope por tipo de operación.
 * Las escrituras comparten el presupuesto por minuto de {@link MachineWriteLimiter}.
 */
@RestController
@RequestMapping("/provision/apps/{appCode}")
@RequiredArgsConstructor
public class MachineAdminController {
  public record ValueRequest(String value) {}

  public record InvitationRequest(
      String email, String role, String username, String displayName, Boolean allowExisting) {}

  public record GroupRequest(String slug, String name, Boolean enabled) {}

  private final MachineAdminService admin;
  private final MachineWriteLimiter limiter;
  private final RoleCatalogService catalog;

  // === Personas ===

  @DeleteMapping("/users/{userId}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.write')")
  public ResponseEntity<Void> remove(
      @PathVariable String appCode, @PathVariable String userId, Authentication auth) {
    return write(auth, appCode, () -> admin.removeFromApp(appCode, userId));
  }

  @PutMapping("/users/{userId}/roles/{role}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.roles')")
  public ResponseEntity<Void> grantRole(
      @PathVariable String appCode,
      @PathVariable String userId,
      @PathVariable String role,
      Authentication auth) {
    return write(auth, appCode, () -> admin.grantRole(appCode, userId, role));
  }

  @DeleteMapping("/users/{userId}/roles/{role}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.roles')")
  public ResponseEntity<Void> revokeRole(
      @PathVariable String appCode,
      @PathVariable String userId,
      @PathVariable String role,
      Authentication auth) {
    return write(auth, appCode, () -> admin.revokeRole(appCode, userId, role));
  }

  @GetMapping("/users/{userId}/attributes")
  @PreAuthorize(
      "@machineAccess.can(authentication, #appCode, 'users.attributes')"
          + " or @machineAccess.can(authentication, #appCode, 'users.read')")
  public List<MachineAdminService.AttributeView> attributes(
      @PathVariable String appCode, @PathVariable String userId) {
    return admin.attributes(appCode, userId);
  }

  @PutMapping("/users/{userId}/attributes/{key}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.attributes')")
  public ResponseEntity<MachineAdminService.AttributeView> setAttribute(
      @PathVariable String appCode,
      @PathVariable String userId,
      @PathVariable String key,
      @RequestBody ValueRequest request,
      Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () -> ResponseEntity.ok(admin.setAttribute(appCode, userId, key, request.value())));
  }

  @PostMapping("/users/{userId}/password-recovery")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.recovery')")
  public ResponseEntity<Void> passwordRecovery(
      @PathVariable String appCode, @PathVariable String userId, Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () -> {
          admin.requestPasswordRecovery(appCode, userId);
          return ResponseEntity.accepted().build();
        });
  }

  @PostMapping("/invitations")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.invite')")
  public ResponseEntity<InvitationService.Summary> invite(
      @PathVariable String appCode, @RequestBody InvitationRequest request, Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () ->
            ResponseEntity.status(HttpStatus.CREATED)
                .body(admin.invite(
                        auth.getName(),
                        appCode,
                        request.email(),
                        request.role(),
                        request.username(),
                        request.displayName(),
                        Boolean.TRUE.equals(request.allowExisting()))));
  }

  /** Invitaciones pendientes de esta aplicación (las de sus administradores y las de máquina). */
  @GetMapping("/invitations")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.invite')")
  public List<InvitationService.Summary> pendingInvitations(@PathVariable String appCode) {
    return admin.pendingInvitations(appCode);
  }

  /**
   * Anula una invitación pendiente de esta aplicación (p. ej. un correo mal escrito). Una de otra
   * aplicación, ya aceptada, caducada, anulada o inexistente da el mismo {@code 404}.
   */
  @DeleteMapping("/invitations/{invitationId}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.invite')")
  public ResponseEntity<Void> revokeInvitation(
      @PathVariable String appCode, @PathVariable String invitationId, Authentication auth) {
    return write(auth, appCode, () -> admin.revokeInvitation(appCode, invitationId));
  }

  // === Catálogo de roles (P2.27) ===

  /** Roles de la aplicación con su descripción. {@code GET /roles} sigue devolviendo solo nombres. */
  @GetMapping("/roles/catalog")
  @PreAuthorize(
      "@machineAccess.can(authentication, #appCode, 'roles.write')"
          + " or @machineAccess.can(authentication, #appCode, 'users.read')"
          + " or @machineAccess.can(authentication, #appCode, 'users.roles')")
  public List<RoleCatalogService.RoleView> roleCatalog(@PathVariable String appCode) {
    return catalog.list(appCode);
  }

  @PostMapping("/roles")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'roles.write')")
  public ResponseEntity<RoleCatalogService.RoleView> createRole(
      @PathVariable String appCode,
      @RequestBody RoleCatalogService.RoleRequest request,
      Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () -> ResponseEntity.status(HttpStatus.CREATED).body(catalog.create(appCode, request)));
  }

  @PatchMapping("/roles/{role}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'roles.write')")
  public ResponseEntity<RoleCatalogService.RoleView> updateRole(
      @PathVariable String appCode,
      @PathVariable String role,
      @RequestBody RoleCatalogService.RoleRequest request,
      Authentication auth) {
    return limiter.run(
        auth, appCode, () -> ResponseEntity.ok(catalog.update(appCode, role, request)));
  }

  @DeleteMapping("/roles/{role}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'roles.write')")
  public ResponseEntity<Void> deleteRole(
      @PathVariable String appCode, @PathVariable String role, Authentication auth) {
    return write(auth, appCode, () -> catalog.delete(appCode, role));
  }

  /** Crea los roles que faltan; nunca borra. {@code dryRun: true} solo informa. */
  @PostMapping("/roles/sync")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'roles.write')")
  public ResponseEntity<RoleCatalogService.SyncResult> syncRoles(
      @PathVariable String appCode,
      @RequestBody RoleCatalogService.SyncRequest request,
      Authentication auth) {
    return limiter.run(auth, appCode, () -> ResponseEntity.ok(catalog.sync(appCode, request)));
  }

  // === Grupos ===

  @GetMapping("/groups")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.read')")
  public List<MachineAdminService.GroupView> groups(@PathVariable String appCode) {
    return admin.listGroups(appCode);
  }

  @GetMapping("/groups/{slug}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.read')")
  public MachineAdminService.GroupView group(@PathVariable String appCode, @PathVariable String slug) {
    return admin.group(appCode, slug);
  }

  @GetMapping("/groups/{slug}/members")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.read')")
  public List<MachineAdminService.GroupMember> members(
      @PathVariable String appCode, @PathVariable String slug) {
    return admin.members(appCode, slug);
  }

  @PostMapping("/groups")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.write')")
  public ResponseEntity<MachineAdminService.GroupView> createGroup(
      @PathVariable String appCode, @RequestBody GroupRequest request, Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () ->
            ResponseEntity.status(HttpStatus.CREATED)
                .body(admin.createGroup(appCode, request.slug(), request.name())));
  }

  @PatchMapping("/groups/{slug}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.write')")
  public ResponseEntity<MachineAdminService.GroupView> updateGroup(
      @PathVariable String appCode,
      @PathVariable String slug,
      @RequestBody GroupRequest request,
      Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () -> ResponseEntity.ok(admin.updateGroup(appCode, slug, request.name(), request.enabled())));
  }

  @PutMapping("/groups/{slug}/attributes/{key}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.write')")
  public ResponseEntity<MachineAdminService.GroupView> setGroupAttribute(
      @PathVariable String appCode,
      @PathVariable String slug,
      @PathVariable String key,
      @RequestBody ValueRequest request,
      Authentication auth) {
    return limiter.run(
        auth,
        appCode,
        () -> ResponseEntity.ok(admin.setGroupAttribute(appCode, slug, key, request.value())));
  }

  @PutMapping("/groups/{slug}/roles/{role}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.write')")
  public ResponseEntity<Void> grantGroupRole(
      @PathVariable String appCode,
      @PathVariable String slug,
      @PathVariable String role,
      Authentication auth) {
    return write(auth, appCode, () -> admin.grantGroupRole(appCode, slug, role));
  }

  @DeleteMapping("/groups/{slug}/roles/{role}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.write')")
  public ResponseEntity<Void> revokeGroupRole(
      @PathVariable String appCode,
      @PathVariable String slug,
      @PathVariable String role,
      Authentication auth) {
    return write(auth, appCode, () -> admin.revokeGroupRole(appCode, slug, role));
  }

  @PutMapping("/groups/{slug}/members/{userId}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.members')")
  public ResponseEntity<Void> addMember(
      @PathVariable String appCode,
      @PathVariable String slug,
      @PathVariable String userId,
      Authentication auth) {
    return write(auth, appCode, () -> admin.addMember(appCode, slug, userId));
  }

  @DeleteMapping("/groups/{slug}/members/{userId}")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'groups.members')")
  public ResponseEntity<Void> removeMember(
      @PathVariable String appCode,
      @PathVariable String slug,
      @PathVariable String userId,
      Authentication auth) {
    return write(auth, appCode, () -> admin.removeMember(appCode, slug, userId));
  }

  private ResponseEntity<Void> write(Authentication auth, String appCode, Runnable operation) {
    return limiter.run(
        auth,
        appCode,
        () -> {
          operation.run();
          return ResponseEntity.noContent().build();
        });
  }
}
