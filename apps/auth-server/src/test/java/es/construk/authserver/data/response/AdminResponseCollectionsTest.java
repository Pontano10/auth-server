package es.construk.authserver.data.response;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AdminResponseCollectionsTest {
  @Test
  void snapshotsAndProtectsCollectionBearingResponses() {
    var authoritiesSource = new ArrayList<>(List.of("ROLE_ADMIN"));
    var consentScopesSource = new ArrayList<>(List.of("openid"));
    var cellsSource = new HashMap<>(Map.of("A1", "x7k"));
    var endpointRolesSource = new ArrayList<>(List.of("ROLE_SUPPORT"));
    var pageItemsSource = new ArrayList<>(List.of("item-1"));
    var detailsRolesSource = new ArrayList<>(List.of("USER"));
    var provisionRolesSource = new ArrayList<>(List.of("USER"));
    var summaryRolesSource = new ArrayList<>(List.of("ADMIN"));
    var ruleAuthoritiesSource = new ArrayList<>(List.of("ROLE_USER"));
    var sessionScopesSource = new ArrayList<>(List.of("profile"));
    var userRolesSource = new ArrayList<>(List.of("OPERATOR"));

    var adminMe = new AdminMeResponse("u-1", authoritiesSource);
    var consent = new ConsentResponse("c-1", "client-1", consentScopesSource, Instant.EPOCH);
    var coordinateCard =
        new CoordinateCardGenerateResponse(
            "u-1", 1, 1, 1, "A", 1, 3, cellsSource, true, Instant.EPOCH);
    var endpointPolicy =
        new EndpointPolicyResponse(1L, 2L, "GET", "/admin/**", "Support", true, endpointRolesSource);
    var page = new PagedResponse<>(pageItemsSource, 1, 0, 10);
    var provisionDetails =
        new ProvisionUserDetailsResponse(
            "u-1", "user", null, false, null, detailsRolesSource, true, false);
    var provision = new ProvisionUserResponse("u-1", "user", null, provisionRolesSource);
    var provisionSummary =
        new ProvisionUserSummaryResponse(
            "u-1", "user", null, true, false, null, summaryRolesSource, false);
    var securityRule = new SecurityRuleDto("/admin/**", "GET", ruleAuthoritiesSource);
    var session =
        new SessionResponse(
            "s-1",
            "client-1",
            "portal",
            sessionScopesSource,
            Instant.EPOCH,
            Instant.EPOCH,
            false,
            "Bearer",
            Instant.EPOCH,
            null,
            false,
            null,
            "ACTIVE",
            null,
            "opaque",
            true);
    var userSummary = new UserSummaryResponse("u-1", "user", null, true, userRolesSource);

    authoritiesSource.clear();
    consentScopesSource.clear();
    cellsSource.clear();
    endpointRolesSource.clear();
    pageItemsSource.clear();
    detailsRolesSource.clear();
    provisionRolesSource.clear();
    summaryRolesSource.clear();
    ruleAuthoritiesSource.clear();
    sessionScopesSource.clear();
    userRolesSource.clear();

    assertEquals(List.of("ROLE_ADMIN"), adminMe.authorities());
    assertEquals(List.of("openid"), consent.scopes());
    assertEquals(Map.of("A1", "x7k"), coordinateCard.cells());
    assertEquals(List.of("ROLE_SUPPORT"), endpointPolicy.roles());
    assertEquals(List.of("item-1"), page.items());
    assertEquals(List.of("USER"), provisionDetails.roles());
    assertEquals(List.of("USER"), provision.roles());
    assertEquals(List.of("ADMIN"), provisionSummary.roles());
    assertEquals(List.of("ROLE_USER"), securityRule.authorities());
    assertEquals(List.of("profile"), session.scopes());
    assertEquals(List.of("OPERATOR"), userSummary.roles());

    assertThrows(UnsupportedOperationException.class, () -> adminMe.authorities().clear());
    assertThrows(UnsupportedOperationException.class, () -> consent.scopes().clear());
    assertThrows(UnsupportedOperationException.class, () -> coordinateCard.cells().clear());
    assertThrows(UnsupportedOperationException.class, () -> endpointPolicy.roles().clear());
    assertThrows(UnsupportedOperationException.class, () -> page.items().clear());
    assertThrows(UnsupportedOperationException.class, () -> provisionDetails.roles().clear());
    assertThrows(UnsupportedOperationException.class, () -> provision.roles().clear());
    assertThrows(UnsupportedOperationException.class, () -> provisionSummary.roles().clear());
    assertThrows(UnsupportedOperationException.class, () -> securityRule.authorities().clear());
    assertThrows(UnsupportedOperationException.class, () -> session.scopes().clear());
    assertThrows(UnsupportedOperationException.class, () -> userSummary.roles().clear());
  }

  @Test
  void preservesNullCollectionComponents() {
    assertNull(new AdminMeResponse("u-1", null).authorities());
    assertNull(new ConsentResponse("c-1", "client-1", null, Instant.EPOCH).scopes());
    assertNull(
        new CoordinateCardGenerateResponse(
                "u-1", 1, 1, 1, "A", 1, 3, null, true, Instant.EPOCH)
            .cells());
    assertNull(new EndpointPolicyResponse(1L, 2L, "GET", "/admin/**", null, true, null).roles());
    assertNull(new PagedResponse<>(null, 0, 0, 10).items());
    assertNull(
        new ProvisionUserDetailsResponse("u-1", "user", null, false, null, null, true, false)
            .roles());
    assertNull(new ProvisionUserResponse("u-1", "user", null, null).roles());
    assertNull(
        new ProvisionUserSummaryResponse("u-1", "user", null, true, false, null, null, false)
            .roles());
    assertNull(new SecurityRuleDto("/admin/**", "GET", null).authorities());
    assertNull(
        new SessionResponse(
                "s-1",
                "client-1",
                "portal",
                null,
                Instant.EPOCH,
                Instant.EPOCH,
                false,
                "Bearer",
                Instant.EPOCH,
                null,
                false,
                null,
                "ACTIVE",
                null,
                "opaque",
                true)
            .scopes());
    assertNull(new UserSummaryResponse("u-1", "user", null, true, null).roles());
  }
}
