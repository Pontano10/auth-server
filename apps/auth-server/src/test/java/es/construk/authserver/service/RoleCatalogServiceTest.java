package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Invitation;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AppSelfRegistrationRepository;
import es.construk.authserver.jpa.repository.InvitationRepository;
import es.construk.authserver.jpa.repository.RolePermissionRepository;
import es.construk.authserver.jpa.repository.RoleRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.service.RoleCatalogService.RoleRequest;
import es.construk.authserver.service.RoleCatalogService.SyncRequest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Bordes del catálogo de roles por aplicación (P2.27) que la prueba HTTP no recorre. */
class RoleCatalogServiceTest {
  private final RoleRepository roles = mock(RoleRepository.class);
  private final AppRepository apps = mock(AppRepository.class);
  private final UserRoleRepository userRoles = mock(UserRoleRepository.class);
  private final UserGroupRepository groups = mock(UserGroupRepository.class);
  private final RolePermissionRepository permissions = mock(RolePermissionRepository.class);
  private final InvitationRepository invitations = mock(InvitationRepository.class);
  private final AppSelfRegistrationRepository selfRegistration =
      mock(AppSelfRegistrationRepository.class);
  private final UserLifecycleEvents events = mock(UserLifecycleEvents.class);
  private final AuditLogService audit = mock(AuditLogService.class);
  private final RoleCatalogService service =
      new RoleCatalogService(
          roles, apps, userRoles, groups, permissions, invitations, selfRegistration, events, audit);
  private App app;
  private final List<Role> stored = new ArrayList<>();

  @BeforeEach
  void setUp() {
    app = new App();
    app.setCode("SHOP");
    when(apps.findByCode("SHOP")).thenReturn(Optional.of(app));
    when(apps.findByCodeForUpdate("SHOP")).thenReturn(Optional.of(app));
    App global = new App();
    global.setCode("GLOBAL");
    when(apps.findByCode("GLOBAL")).thenReturn(Optional.of(global));
    when(apps.findByCodeForUpdate("GLOBAL")).thenReturn(Optional.of(global));
    when(roles.findByAppCode(eq("SHOP"), any(Sort.class))).thenAnswer(i -> List.copyOf(stored));
    when(roles.findByAppCode("SHOP")).thenAnswer(i -> List.copyOf(stored));
    when(roles.findByAppCodeAndName(eq("SHOP"), anyString()))
        .thenAnswer(
            i -> stored.stream().filter(r -> r.getName().equals(i.getArgument(1))).findFirst());
    when(roles.save(any(Role.class))).thenAnswer(i -> i.getArgument(0));
    when(invitations.findPendingForApp(eq("SHOP"), any())).thenReturn(List.of());
  }

  private Role role(long id, String name, String description) {
    Role r = new Role();
    r.setId(id);
    r.setApp(app);
    r.setName(name);
    r.setDescription(description);
    stored.add(r);
    return r;
  }

  private static String code(Runnable call) {
    var e = assertThrows(ResponseStatusException.class, call::run);
    return e.getStatusCode().value() + " " + e.getReason();
  }

  @Test
  void theGlobalScopeAndMissingBodiesAreRefused() {
    assertEquals("404 not_found", code(() -> service.list("GLOBAL")));
    assertEquals("404 not_found", code(() -> service.list("NOPE")));
    assertEquals("400 invalid_request", code(() -> service.create("SHOP", null)));
    assertEquals("400 invalid_request", code(() -> service.update("SHOP", "a", null)));
    assertEquals("400 invalid_request", code(() -> service.sync("SHOP", null)));
    assertEquals("400 invalid_request", code(() -> service.sync("SHOP", new SyncRequest(null, true))));
  }

  @Test
  void namesAndDescriptionsAreValidated() {
    assertEquals("422 invalid_role_name", code(() -> RoleCatalogService.validName(null)));
    assertEquals("422 invalid_role_name", code(() -> RoleCatalogService.validName("-x")));
    assertEquals("422 invalid_role_name", code(() -> RoleCatalogService.validName("a".repeat(65))));
    assertEquals("app:admin.v2", RoleCatalogService.validName("app:admin.v2"));
    assertNull(RoleCatalogService.validDescription(null));
    assertNull(RoleCatalogService.validDescription("   "), "blank clears the description");
    assertEquals("Ventas", RoleCatalogService.validDescription("  Ventas "));
    assertEquals(
        "422 invalid_description", code(() -> RoleCatalogService.validDescription("a\u0007b")));
    assertEquals(
        "422 invalid_description", code(() -> RoleCatalogService.validDescription("x".repeat(256))));
  }

  @Test
  void createRefusesDuplicatesAndAFullCatalogue() {
    role(1, "seller", null);
    assertEquals("409 role_exists", code(() -> service.create("SHOP", new RoleRequest("seller", null))));
    for (int i = 0; i < RoleCatalogService.MAX_ROLES_PER_APP; i++) role(10 + i, "r" + i, null);
    assertEquals("409 too_many_roles", code(() -> service.create("SHOP", new RoleRequest("new", null))));
    verifyNoInteractions(events);
  }

  @Test
  void updateWithoutChangesTouchesNothing() {
    role(1, "seller", "Ventas");
    var view = service.update("SHOP", "seller", new RoleRequest("seller", "Ventas"));
    assertEquals("Ventas", view.description());
    view = service.update("SHOP", "seller", new RoleRequest(null, null));
    assertEquals("seller", view.name());
    verify(roles, never()).save(any());
    verifyNoInteractions(events, audit);
    assertEquals("404 role_not_found", code(() -> service.update("SHOP", "nope", new RoleRequest("x", null))));
  }

  @Test
  void renamingKeepsPendingInvitationsAndRefusesATakenName() {
    role(1, "seller", null);
    role(2, "buyer", null);
    assertEquals(
        "409 role_exists", code(() -> service.update("SHOP", "seller", new RoleRequest("buyer", null))));
    Invitation mine = new Invitation();
    mine.setRoleName("seller");
    Invitation other = new Invitation();
    other.setRoleName("buyer");
    when(invitations.findPendingForApp(eq("SHOP"), any())).thenReturn(List.of(mine, other));
    var view = service.update("SHOP", "seller", new RoleRequest("vendor", "Ventas"));
    assertEquals("vendor", view.name());
    assertEquals("vendor", mine.getRoleName());
    assertEquals("buyer", other.getRoleName());
    verify(invitations).save(mine);
    verify(events).publishRole(app, UserLifecycleEvents.ROLE_UPDATED, "vendor", "seller");
  }

  @Test
  void aRoleIsInUseThroughAnyOfItsLinks() {
    Role r = role(1, "seller", null);
    assertFalse(service.inUse(r));
    Invitation pending = new Invitation();
    pending.setRoleName("seller");
    when(invitations.findPendingForApp(eq("SHOP"), any())).thenReturn(List.of(pending));
    assertTrue(service.inUse(r), "pending invitation");
    when(invitations.findPendingForApp(eq("SHOP"), any())).thenReturn(List.of());
    when(selfRegistration.existsByDefaultRoleId(1L)).thenReturn(true);
    assertTrue(service.inUse(r), "open registration default role");
    when(selfRegistration.existsByDefaultRoleId(1L)).thenReturn(false);
    when(permissions.existsByRole_Id(1L)).thenReturn(true);
    assertTrue(service.inUse(r), "endpoint permission");
    when(permissions.existsByRole_Id(1L)).thenReturn(false);
    when(groups.existsByRoles_Id(1L)).thenReturn(true);
    assertTrue(service.inUse(r), "group");
    assertEquals("409 role_in_use", code(() -> service.delete("SHOP", "seller")));
    verify(roles, never()).delete(any());
  }

  @Test
  void syncRefusesBadListsAndAnOverflow() {
    assertEquals(
        "422 invalid_role_name",
        code(() -> service.sync("SHOP", new SyncRequest(Collections.singletonList(null), false))));
    assertEquals(
        "422 duplicate_role",
        code(
            () ->
                service.sync(
                    "SHOP",
                    new SyncRequest(
                        List.of(new RoleRequest("a", null), new RoleRequest("a", "x")), false))));
    for (int i = 0; i < RoleCatalogService.MAX_ROLES_PER_APP; i++) role(10 + i, "r" + i, null);
    assertEquals(
        "409 too_many_roles",
        code(() -> service.sync("SHOP", new SyncRequest(List.of(new RoleRequest("new", null)), false))));
    verify(roles, never()).save(any());
  }

  @Test
  void syncWithoutChangesWritesNoAudit() {
    role(1, "seller", "Ventas");
    role(2, "legacy", null);
    var result =
        service.sync(
            "SHOP",
            new SyncRequest(
                Arrays.asList(new RoleRequest("seller", null), new RoleRequest("seller2", null)),
                null));
    assertFalse(result.dryRun(), "null dryRun means a real run");
    assertEquals(List.of("seller2"), result.created());
    assertEquals(List.of("seller"), result.unchanged(), "no description: kept as it is");
    assertEquals("legacy", result.extra().get(0).name());
    assertFalse(result.extra().get(0).inUse());

    clearInvocations(audit);
    var again = service.sync("SHOP", new SyncRequest(List.of(new RoleRequest("seller", "Ventas")), false));
    assertEquals(List.of("seller"), again.unchanged());
    verifyNoInteractions(audit);
  }
}
