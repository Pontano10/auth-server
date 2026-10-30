package es.construk.authserver.data.request;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class AdminRequestCollectionsTest {
  @Test
  void snapshotsAndProtectsCollectionBearingAdministrativeRequests() {
    var userIdsSource = new ArrayList<>(List.of("u1"));
    var audienceIdsSource = new ArrayList<>(List.of(4L));
    var endpointRolesSource = new ArrayList<>(List.of("AUDITOR"));
    var provisionRolesSource = new ArrayList<>(List.of("USER"));
    var userRolesSource = new ArrayList<>(List.of("OPERATOR"));

    var adminUsers = new AppAdminUsersUpdateRequest(userIdsSource);
    var clientAudiences = new ClientAudiencesUpdateRequest(audienceIdsSource);
    var endpointRoles = new EndpointPolicyRolesRequest(endpointRolesSource);
    var provisionUser =
        new ProvisionUserRequest("sub-1", "user", null, false, null, null, provisionRolesSource);
    var userRoles = new UserRolesUpdateRequest(userRolesSource);

    userIdsSource.clear();
    audienceIdsSource.clear();
    endpointRolesSource.clear();
    provisionRolesSource.clear();
    userRolesSource.clear();

    assertEquals(List.of("u1"), adminUsers.userIds());
    assertEquals(List.of(4L), clientAudiences.audienceIds());
    assertEquals(List.of("AUDITOR"), endpointRoles.roles());
    assertEquals(List.of("USER"), provisionUser.roles());
    assertEquals(List.of("OPERATOR"), userRoles.roles());
    assertThrows(UnsupportedOperationException.class, () -> adminUsers.userIds().clear());
    assertThrows(UnsupportedOperationException.class, () -> clientAudiences.audienceIds().clear());
    assertThrows(UnsupportedOperationException.class, () -> endpointRoles.roles().clear());
    assertThrows(UnsupportedOperationException.class, () -> provisionUser.roles().clear());
    assertThrows(UnsupportedOperationException.class, () -> userRoles.roles().clear());
  }

  @Test
  void preservesNullCollectionComponents() {
    assertNull(new AppAdminUsersUpdateRequest(null).userIds());
    assertNull(new ClientAudiencesUpdateRequest(null).audienceIds());
    assertNull(new EndpointPolicyRolesRequest(null).roles());
    assertNull(new ProvisionUserRequest("sub-1", "user", null, false, null, null, null).roles());
    assertNull(new UserRolesUpdateRequest(null).roles());
  }
}
