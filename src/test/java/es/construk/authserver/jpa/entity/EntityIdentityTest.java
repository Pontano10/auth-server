package es.construk.authserver.jpa.entity;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HashSet;
import java.util.List;
import org.junit.jupiter.api.Test;

class EntityIdentityTest {
  @Test
  void compositeKeysRemainDistinctInCollections() {
    assertIdentity(
        new UserRoleId("u", 1L),
        new UserRoleId("u", 1L),
        new UserRoleId("v", 1L),
        new UserRoleId("u", 2L));
    assertIdentity(
        new AppAdminUserId(1L, "u"),
        new AppAdminUserId(1L, "u"),
        new AppAdminUserId(2L, "u"),
        new AppAdminUserId(1L, "v"));
    assertIdentity(
        new ClientAudienceId("c", 1L),
        new ClientAudienceId("c", 1L),
        new ClientAudienceId("d", 1L),
        new ClientAudienceId("c", 2L));
    assertIdentity(
        new RolePermissionId(1L, 2L),
        new RolePermissionId(1L, 2L),
        new RolePermissionId(3L, 2L),
        new RolePermissionId(1L, 3L));
    assertEquals(new ClientAudienceId(), new ClientAudienceId());
    assertEquals(new RolePermissionId(), new RolePermissionId());
  }

  @Test
  void transientEntitiesDoNotCollapseIntoOneIdentity() {
    Client first = new Client();
    Client second = new Client();
    assertSame(first, first);
    assertEquals(first, first);
    assertNotEquals(first, second);
    assertNotEquals(first, new Client("c"));
    assertEquals(31, first.hashCode());
    assertIdentity(new Client("c"), new Client("c"), new Client("d"), second);
    Role one = role(1L);
    Role two = role(2L);
    Role transientRole = new Role();
    assertIdentity(one, role(1L), two, transientRole);
    assertEquals(transientRole, transientRole);
    assertNotEquals(transientRole, one);
    assertNotEquals(transientRole, new Role());
    assertEquals(31, transientRole.hashCode());
  }

  private static Role role(Long id) {
    Role r = new Role();
    r.setId(id);
    return r;
  }

  private static void assertIdentity(Object first, Object equal, Object other, Object another) {
    assertEquals(first, first);
    assertEquals(first, equal);
    assertEquals(equal, first);
    assertEquals(first.hashCode(), equal.hashCode());
    assertNotEquals(first, null);
    assertNotEquals(first, "different type");
    assertNotEquals(first, other);
    assertNotEquals(first, another);
    assertEquals(3, new HashSet<>(List.of(first, equal, other, another)).size());
  }
}
