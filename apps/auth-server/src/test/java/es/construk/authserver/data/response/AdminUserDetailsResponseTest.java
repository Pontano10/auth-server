package es.construk.authserver.data.response;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class AdminUserDetailsResponseTest {
  @Test
  void snapshotsAndProtectsTheUserDetailsResponseCollections() {
    var sourceRoles = new ArrayList<>(List.of("reader"));
    var appRoles = new AppRolesResponse("app-1", sourceRoles);
    var sourceRolesByApp = new ArrayList<>(List.of(appRoles));
    var sourceAppStates =
        new ArrayList<>(List.of(new UserAppStateResponse("app-1", Instant.EPOCH, 0, 0, null, null)));
    var response = new AdminUserDetailsResponse(null, sourceRolesByApp, sourceAppStates);

    sourceRoles.clear();
    sourceRolesByApp.clear();
    sourceAppStates.clear();

    assertEquals(List.of("reader"), response.rolesByApp().get(0).roles());
    assertEquals(1, response.appStates().size());
    assertThrows(
        UnsupportedOperationException.class, () -> response.rolesByApp().clear());
    assertThrows(
        UnsupportedOperationException.class, () -> response.rolesByApp().get(0).roles().clear());
    assertThrows(UnsupportedOperationException.class, () -> response.appStates().clear());
  }

  @Test
  void preservesNullCollectionComponents() {
    var roles = new AppRolesResponse("app-1", null);
    var details = new AdminUserDetailsResponse(null, null, null);

    assertNull(roles.roles());
    assertNull(details.rolesByApp());
    assertNull(details.appStates());
  }
}
