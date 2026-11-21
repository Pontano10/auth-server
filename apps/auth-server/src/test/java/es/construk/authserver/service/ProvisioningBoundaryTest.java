package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.ProvisionUserRequest;
import es.construk.authserver.jpa.entity.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.springframework.data.domain.Sort;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

class ProvisioningBoundaryTest extends AdminServiceFixture {
  @InjectMocks ProvisioningService service;
  @org.mockito.Mock es.construk.authserver.jpa.repository.UserAppBlockRepository appBlocks;

  ProvisionUserRequest request(String sub, String name, String password, List<String> names) {
    return new ProvisionUserRequest(sub, name, null, null, null, password, names);
  }

  UserRole link(Role role) {
    UserRole ur = new UserRole();
    ur.setUser(user);
    ur.setRole(role);
    ur.setId(new UserRoleId("user", role.getId()));
    return ur;
  }

  @Test
  void creationUsesGeneratedIdentityAndValidatesPasswords() {
    for (String name : Arrays.asList(null, " "))
      assertThrows(
          IllegalArgumentException.class,
          () -> service.provisionUser("APP", request(null, name, null, null)));
    for (String password : Arrays.asList(null, " ", "Temporary123!")) {
      var created =
          service.provisionUser(
              "APP", request("unknown", "new-user", password, Arrays.asList(null, " ")));
      assertEquals("created", created.userId());
    }
    verify(strength, times(2)).generate();
    verify(history, times(3)).record(eq("created"), anyString());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            service.provisionUser("APP", request("unknown", "new-user", null, List.of("absent"))));
  }

  @Test
  void crossApplicationIdentityRequiresSuperadminAndPreservesForeignRoles() {
    Role foreign = role(9L, "foreign");
    foreign.setApp(app(9L, "OTHER"));
    Role removed = role(1L, "old");
    Role retained = role(2L, "keep");
    Role added = role(3L, "new");
    var foreignLink = link(foreign);
    var oldLink = link(removed);
    var keepLink = link(retained);
    when(userRoles.findByIdUserId("user")).thenReturn(List.of(foreignLink, oldLink, keepLink));
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    var req = request(" user ", "alice", "Temporary123!", List.of("keep", "new"));
    status(403, () -> service.provisionUser("APP", req));
    SecurityContextHolder.getContext()
        .setAuthentication(
            new UsernamePasswordAuthenticationToken(
                "admin", null, List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_admin"))));
    status(403, () -> service.provisionUser("APP", req));
    verify(users, never()).save(any());
    SecurityContextHolder.getContext()
        .setAuthentication(
            new UsernamePasswordAuthenticationToken(
                "super", null, List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_superadmin"))));
    when(roles.findByAppCodeAndName("APP", "keep")).thenReturn(Optional.of(retained));
    when(roles.findByAppCodeAndName("APP", "new")).thenReturn(Optional.of(added));
    status(
        409,
        () ->
            service.provisionUser(
                "APP",
                new ProvisionUserRequest(
                    "user", "alice", "changed@example.test", null, null, null, null)));
    user.setRequireMfa(true);
    user.setMfaMethod("EMAIL_CODE");
    var result =
        service.provisionUser(
            "APP",
            new ProvisionUserRequest(
                "user",
                "alice",
                "alice@example.test",
                true,
                "EMAIL_CODE",
                "Temporary123!",
                List.of("keep", "new")));
    assertEquals("alice@example.test", result.email());
    assertTrue(user.isRequireMfa());
    assertEquals("EMAIL_CODE", user.getMfaMethod());
    verify(userRoles).delete(oldLink);
    verify(userRoles, never()).delete(foreignLink);
    verify(userRoles).save(argThat(ur -> ur.getRole().equals(added)));
    verify(revocation).revokeForUser("user");
    service.provisionUser("APP", request(" ", "alice", " ", null));
    service.provisionUser("APP", request(null, "alice", null, null));
    assertEquals("alice@example.test", user.getEmail());
    verify(revocation, times(1)).revokeForUser("user");
  }

  @Test
  void appProvisionerCannotClaimRolelessOrForeignGroupOnlyAccounts() {
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    when(userRoles.findByIdUserId("user")).thenReturn(List.of());
    when(userGroups.findInheritedRoles("user")).thenReturn(List.of());
    status(403, () -> service.provisionUser("APP", request("user", "alice", null, List.of())));

    Role foreign = role(9L, "foreign");
    foreign.setApp(app(9L, "OTHER"));
    when(userGroups.findInheritedRoles("user")).thenReturn(List.of(foreign));
    status(403, () -> service.provisionUser("APP", request("user", "alice", null, List.of())));

    Role local = role(10L, "local");
    when(userGroups.findInheritedRoles("user")).thenReturn(List.of(local));
    service.provisionUser("APP", request("user", "alice", null, List.of()));
    verify(users).save(user);
  }

  @Test
  void readModelsFilterRolesAndDoNotExposeForeignUsers() {
    Role z = role(2L, "z");
    Role a = role(1L, "a");
    Role foreign = role(9L, "foreign");
    foreign.setApp(app(9L, "OTHER"));
    user.setRoles(List.of(link(z), link(foreign), link(a)));
    User second = new User();
    second.setUserId("second");
    second.setUsername("BOB");
    when(users.findByAppCode("APP")).thenReturn(List.of(second, user));
    var listed = service.listUsers("APP");
    assertEquals("alice", listed.get(0).username());
    assertEquals(List.of("a", "z"), listed.get(0).roles());
    when(roles.findByAppCode("APP", Sort.by("name"))).thenReturn(List.of(a, z));
    assertEquals(List.of("a", "z"), service.listRoleNames("APP"));
    when(userRoles.findByIdUserId("user")).thenReturn(user.getRoles());
    assertEquals(List.of("z", "a"), service.getUser("APP", "user").roles());
    status(404, () -> service.getUser("MISSING", "user"));
    assertThrows(IllegalArgumentException.class, () -> service.getUser("APP", "absent"));
  }
}
