package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.*;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.security.TemporaryPasswordSupport;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.springframework.data.domain.*;

class AdminUsersCoverageTest extends AdminServiceFixture {
  @org.mockito.Mock EmailIdentityService emailIdentity;
  @InjectMocks AdminUsersService service;

  @Test
  void creationValidatesIdentityAndPasswordState() {
    for (String name : Arrays.asList(null, " "))
      status(
          400,
          () -> service.createUser(new AdminUserCreateRequest(null, name, null, null, null, null)));
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    status(
        409,
        () ->
            service.createUser(new AdminUserCreateRequest(null, "alice", null, null, null, null)));
    when(users.findByEmail("alice@example.test")).thenReturn(Optional.of(user));
    status(
        409,
        () ->
            service.createUser(
                new AdminUserCreateRequest(null, "other", "alice@example.test", null, null, null)));
    status(
        400,
        () ->
            service.createUser(
                new AdminUserCreateRequest("supplied", "other", null, null, null, null)));
    for (String id : Arrays.asList(null, " "))
      for (String pwd : Arrays.asList(null, " ", "Temporary123!")) {
        var r =
            service.createUser(
                new AdminUserCreateRequest(id, " new ", " ", true, " EMAIL_CODE ", pwd));
        assertEquals("new", r.username());
        assertNull(r.email());
        assertTrue(r.requireMfa());
        assertEquals("EMAIL_CODE", r.mfaMethod());
      }
    service.createUser(
        new AdminUserCreateRequest(null, "new", "new@example.test", false, null, "Temporary123!"));
    verify(history, atLeastOnce()).record(eq("created"), anyString());
  }

  @Test
  void updatesValidateUniquenessAndRevokeOnPasswordChange() {
    assertEquals(
        "alice",
        service
            .updateUser("user", new AdminUserUpdateRequest(null, null, null, null, null))
            .username());
    status(
        409,
        () ->
            service.updateUser(
                "user",
                new AdminUserUpdateRequest(
                    "alice", "alice@example.test", true, "EMAIL_CODE", " ")));
    for (String invalid : List.of(" ", "\t"))
      status(
          400,
          () ->
              service.updateUser(
                  "user", new AdminUserUpdateRequest(invalid, null, null, null, null)));
    User other = new User();
    other.setUserId("other");
    when(users.findByUsername("taken")).thenReturn(Optional.of(other));
    status(
        409,
        () ->
            service.updateUser(
                "user", new AdminUserUpdateRequest("taken", null, null, null, null)));
    when(users.findByUsername("new")).thenReturn(Optional.of(user));
    when(emailIdentity.changeLocked(eq(user), any()))
        .thenAnswer(
            i -> {
              user.setEmail(i.getArgument(1));
              return true;
            });
    var r =
        service.updateUser(
            "user",
            new AdminUserUpdateRequest("new", "new@example.test", false, " ", "Changed123!"));
    assertEquals("new", r.username());
    assertEquals("new@example.test", r.email());
    verify(emailIdentity).changeLocked(user, "new@example.test");
    assertNull(r.mfaMethod());
    assertEquals(
        TemporaryPasswordSupport.TEMPORARY_PASSWORD_CHANGED_AT, user.getPasswordChangedAt());
    verify(revocation).revokeForUser("user");
    assertNull(
        service
            .updateUser("user", new AdminUserUpdateRequest("other", " ", null, null, null))
            .email());
    status(
        404,
        () ->
            service.updateUser(
                "missing", new AdminUserUpdateRequest(null, null, null, null, null)));
  }

  @Test
  void listingAndRoleReplacementPreserveOtherApplications() {
    Role reader = role(4L, "reader"), old = role(5L, "old"), other = role(6L, "other");
    other.setApp(app(7L, "OTHER"));
    UserRole keep = link(reader), remove = link(old), foreign = link(other);
    when(userRoles.findByIdUserId("user")).thenReturn(List.of(keep, remove, foreign));
    when(roles.findByAppCodeAndName("APP", "reader")).thenReturn(Optional.of(reader));
    Role added = role(8L, "added");
    when(roles.findByAppCodeAndName("APP", "added")).thenReturn(Optional.of(added));
    service.setUserRoles(
        "APP",
        "user",
        new UserRolesUpdateRequest(Arrays.asList(null, " ", " reader ", "reader", "added")));
    verify(userRoles).delete(remove);
    verify(userRoles, never()).delete(foreign);
    verify(userRoles).save(argThat(l -> l.getRole().equals(added)));
    service.setUserRoles("APP", "user", new UserRolesUpdateRequest(null));
    status(
        404,
        () -> service.setUserRoles("APP", "user", new UserRolesUpdateRequest(List.of("unknown"))));
    assertEquals(2, service.getUserDetails("user").rolesByApp().size());
    status(404, () -> service.getUserDetails("missing"));
    when(users.findAll(any(Sort.class))).thenReturn(List.of(user));
    assertEquals(1, service.listUsers().size());
    when(users.search(anyString(), any(Pageable.class))).thenReturn(new PageImpl<>(List.of(user)));
    assertEquals(1, service.listUsersPage(null, -1, 0).size());
    assertEquals(200, service.listUsersPage(" alice ", 2, 1000).size());
  }

  UserRole link(Role role) {
    UserRole l = new UserRole();
    l.setId(new UserRoleId("user", role.getId()));
    l.setUser(user);
    l.setRole(role);
    return l;
  }
}
