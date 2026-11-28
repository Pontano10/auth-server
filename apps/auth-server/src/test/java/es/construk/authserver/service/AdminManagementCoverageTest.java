package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.*;
import es.construk.authserver.jpa.entity.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.springframework.data.domain.*;

class AdminManagementCoverageTest extends AdminServiceFixture {
  @InjectMocks AdminRoleService roleService;
  @InjectMocks AdminAppAdminService adminService;
  @InjectMocks AdminUserQueryService queryService;
  @InjectMocks AdminSessionService sessionService;
  @InjectMocks AdminUserService userService;

  @Test
  void roleLifecycleAndInUseProtection() {
    when(roles.save(any())).thenAnswer(i -> i.getArgument(0));
    Role reader = role(4L, "reader");
    when(roles.findByAppCodeAndName("APP", "reader")).thenReturn(Optional.of(reader));
    assertEquals("created", roleService.createRole("APP", new RoleCreateRequest("created")).name());
    status(409, () -> roleService.createRole("APP", new RoleCreateRequest("reader")));
    status(404, () -> roleService.createRole("missing", new RoleCreateRequest("reader")));
    when(roles.findByAppCode(eq("APP"), any(Sort.class))).thenReturn(List.of(reader));
    assertEquals("reader", roleService.listRoles("APP").getFirst().name());
    assertEquals(
        "reader", roleService.updateRole("APP", "reader", new RoleCreateRequest("reader")).name());
    when(roles.findByAppCodeAndName("APP", "new")).thenReturn(Optional.of(reader));
    assertEquals(
        "new", roleService.updateRole("APP", "reader", new RoleCreateRequest("new")).name());
    when(roles.findByAppCodeAndName("APP", "duplicate"))
        .thenReturn(Optional.of(role(7L, "duplicate")));
    status(409, () -> roleService.updateRole("APP", "reader", new RoleCreateRequest("duplicate")));
    assertEquals(
        "unused", roleService.updateRole("APP", "reader", new RoleCreateRequest("unused")).name());
    when(roleCatalog.inUse(reader)).thenReturn(true);
    status(409, () -> roleService.deleteRole("APP", "reader"));
    when(roleCatalog.inUse(reader)).thenReturn(false);
    roleService.deleteRole("APP", "reader");
    verify(roles).delete(reader);
    // P2.27: renaming keeps pending invitations usable and every change reaches the app's webhook.
    verify(roleCatalog).renamed(any(), eq("reader"), eq("new"));
    verify(lifecycleEvents).publishRole(any(), eq(UserLifecycleEvents.ROLE_CREATED), eq("created"), isNull());
    verify(lifecycleEvents).publishRole(any(), eq(UserLifecycleEvents.ROLE_DELETED), eq("reader"), isNull());
    status(404, () -> roleService.deleteRole("APP", "missing"));
    status(404, () -> roleService.updateRole("APP", "missing", new RoleCreateRequest("x")));
  }

  @Test
  void onlyGlobalAdminsCanBeAssignedAsApplicationManagers() {
    status(
        400,
        () ->
            adminService.setAppAdminUsers("APP", new AppAdminUsersUpdateRequest(List.of("user"))));
    when(userRoles.existsByUserIdAndAppCodeAndRoleName("user", "GLOBAL", "admin")).thenReturn(true);
    AppAdminUser aa = new AppAdminUser();
    aa.setUser(user);
    when(managers.findByAppCodeWithUser("APP")).thenReturn(List.of(aa));
    assertEquals(
        "alice",
        adminService
            .setAppAdminUsers(
                "APP", new AppAdminUsersUpdateRequest(Arrays.asList(null, " ", " user ", "user")))
            .getFirst()
            .username());
    verify(managers)
        .save(argThat(a -> a.getUser().equals(user) && a.getId().getAppId().equals(1L)));
    adminService.setAppAdminUsers("APP", null);
    adminService.setAppAdminUsers("APP", new AppAdminUsersUpdateRequest(null));
    when(userRoles.existsByUserIdAndAppCodeAndRoleName("missing", "GLOBAL", "admin"))
        .thenReturn(true);
    status(
        404,
        () ->
            adminService.setAppAdminUsers(
                "APP", new AppAdminUsersUpdateRequest(List.of("missing"))));
    status(404, () -> adminService.listAppAdminUsers("missing"));
    when(users.searchByRole(eq("GLOBAL"), eq("admin"), anyString(), any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(user)));
    assertEquals(1, adminService.searchGlobalAdminUsers(null, 0).size());
    assertEquals(1, adminService.searchGlobalAdminUsers(" alice ", 100).size());
  }

  @Test
  void userQueriesFilterRolesByApplicationAndClampPagination() {
    Role reader = role(4L, "reader"), other = role(5L, "foreign");
    other.setApp(app(9L, "OTHER"));
    UserRole a = new UserRole();
    a.setRole(reader);
    UserRole b = new UserRole();
    b.setRole(other);
    user.setRoles(new ArrayList<>(List.of(a, b)));
    when(users.findByAppCode("APP")).thenReturn(List.of(user));
    assertEquals(List.of("reader"), queryService.listUsersByApp("APP").getFirst().roles());
    assertEquals("alice", queryService.profile("user").username());
    status(404, () -> queryService.profile("missing"));
    when(userRoles.findByIdUserId("user")).thenReturn(List.of(a, b));
    assertEquals(2, queryService.rolesByUser("user").size());
    when(users.searchByApp(eq("APP"), anyString(), any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(user)));
    when(users.searchByRole(eq("APP"), eq("reader"), anyString(), any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(user)));
    assertEquals(1, queryService.listUsersByAppPage("APP", null, null, -1, 0).size());
    assertEquals(
        200, queryService.listUsersByAppPage("APP", " alice ", " reader ", 1, 1000).size());
    assertEquals(1, queryService.listUsersByAppPage("APP", "", " ", 0, 1).items().size());
    status(400, () -> queryService.lookupForApp("APP", null));
    when(users.findByUsername("alice")).thenReturn(java.util.Optional.of(user));
    assertEquals(List.of("reader"), queryService.lookupForApp("APP", " alice ").roles());
  }

  @Test
  void sessionRevocationChecksOwnershipAndMapsPagedCredentials() {
    Token valid = token("valid");
    valid.setScopes("openid profile");
    when(families.findUsablePage(eq("user"), any(), any()))
        .thenReturn(new PageImpl<>(List.of(valid.getFamily())));
    when(tokens.findUsableByFamilies(any(), any())).thenReturn(List.of(valid));
    assertEquals(1, sessionService.sessions("user", 0, 20, null).items().size());
    when(grants.lock("valid")).thenReturn(Optional.of(valid.getFamily()));
    status(403, () -> sessionService.revokeSession("another", "valid"));
    sessionService.revokeSession("user", "valid");
    verify(grants).revokeLocked(valid.getFamily(), "USER_REVOKED");
    verify(audit).record("REVOKE_SESSION", "SESSION", "valid", "APP", null);
    client.setApp(null);
    valid.setScopes(null);
    var response = sessionService.sessions("user", 0, 20, null).items().getFirst();
    assertNull(response.appCode());
    assertTrue(response.scopes().isEmpty());
    status(404, () -> sessionService.revokeSession("user", "missing"));
    for (int[] bad : new int[][] {{-1, 20}, {1000001, 20}, {0, 0}, {0, 101}})
      status(400, () -> sessionService.sessions("user", bad[0], bad[1], null));
  }

  @Test
  void duplicateCredentialRowsKeepOneFamilyAndEffectiveDeadline() {
    Token older = token("older");
    Token newer = token("newer");
    newer.setFamily(older.getFamily());
    older.setCreatedAt(Instant.EPOCH);
    newer.setCreatedAt(Instant.EPOCH.plusSeconds(1));
    newer.setRefreshToken("refresh-digest");
    newer.setRefreshExpiresAt(Instant.now().plusSeconds(2000));
    newer.getFamily().setExpiresAt(Instant.now().plusSeconds(1000));
    newer.getFamily().getGrant().setExpiresAt(Instant.now().plusSeconds(900));
    when(families.findUsablePage(eq("user"), any(), any()))
        .thenReturn(new PageImpl<>(List.of(older.getFamily())));
    when(tokens.findUsableByFamilies(any(), any())).thenReturn(List.of(older, newer, older));
    var response = sessionService.sessions("user", 0, 20, null).items().getFirst();
    assertTrue(response.renewable());
    assertEquals(newer.getFamily().getGrant().getExpiresAt(), response.expiresAt());
    newer.setRefreshExpiresAt(Instant.EPOCH);
    assertFalse(sessionService.sessions("user", 0, 20, null).items().getFirst().renewable());
  }

  @Test
  void blockingAndUnblockingChangesIdentityState() {
    userService.blockUser("user");
    assertFalse(user.isEnabled());
    verify(revocation).revokeForUser("user");
    userService.unblockUser("user");
    assertTrue(user.isEnabled());
    status(404, () -> userService.blockUser("missing"));
  }

  Token token(String id) {
    Token t = new Token();
    t.setId(id);
    t.setFamily(family(id));
    t.setUser(user);
    t.setClient(client);
    t.setExpiresAt(Instant.now().plusSeconds(600));
    return t;
  }
}
