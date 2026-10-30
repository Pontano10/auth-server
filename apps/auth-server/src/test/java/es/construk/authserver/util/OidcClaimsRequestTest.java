package es.construk.authserver.util;

import static org.junit.jupiter.api.Assertions.*;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class OidcClaimsRequestTest {
  @Test
  @SuppressWarnings({"rawtypes", "unchecked"})
  void requestSnapshotsAndProtectsAllCollectionComponents() {
    Set<String> idToken = new LinkedHashSet<>(List.of("email"));
    Set<String> userInfo = new LinkedHashSet<>(List.of("name"));
    Set<String> essentialIdToken = new LinkedHashSet<>(List.of("email"));
    Set<String> essentialUserInfo = new LinkedHashSet<>(List.of("name"));
    var parsedQualifiers =
        OidcClaimsRequest.parse(
            "{\"id_token\":{\"email\":{\"value\":\"person@example.test\"}},"
                + "\"userinfo\":{\"name\":{\"values\":[\"Ada\",\"Grace\"]}}}");
    Map idTokenQualifiers = new LinkedHashMap(parsedQualifiers.idTokenQualifiers());
    Map userInfoQualifiers = new LinkedHashMap(parsedQualifiers.userInfoQualifiers());

    var request =
        new OidcClaimsRequest.Request(
            idToken,
            userInfo,
            essentialIdToken,
            essentialUserInfo,
            idTokenQualifiers,
            userInfoQualifiers);

    idToken.clear();
    userInfo.clear();
    essentialIdToken.clear();
    essentialUserInfo.clear();
    idTokenQualifiers.clear();
    userInfoQualifiers.clear();

    assertEquals(Set.of("email"), request.idToken());
    assertEquals(Set.of("name"), request.userInfo());
    assertEquals(Set.of("email"), request.essentialIdToken());
    assertEquals(Set.of("name"), request.essentialUserInfo());
    assertEquals(Set.of("email"), request.idTokenQualifiers().keySet());
    assertEquals(Set.of("name"), request.userInfoQualifiers().keySet());
    assertThrows(UnsupportedOperationException.class, () -> request.idToken().clear());
    assertThrows(UnsupportedOperationException.class, () -> request.userInfo().clear());
    assertThrows(UnsupportedOperationException.class, () -> request.essentialIdToken().clear());
    assertThrows(UnsupportedOperationException.class, () -> request.essentialUserInfo().clear());
    assertThrows(
        UnsupportedOperationException.class, () -> request.idTokenQualifiers().clear());
    assertThrows(
        UnsupportedOperationException.class, () -> request.userInfoQualifiers().clear());
  }

  @Test
  void parsesOnlySupportedDestinationsAndKeepsEssentialnessInCanonicalForm() {
    var request =
        OidcClaimsRequest.parse(
            "{\"userinfo\":{\"email\":{\"essential\":true}},"
                + "\"id_token\":{\"name\":null}}");

    assertEquals(List.of("name"), request.idToken().stream().toList());
    assertEquals(List.of("email"), request.userInfo().stream().toList());
    assertEquals(List.of("email"), request.essentialUserInfo().stream().toList());
    assertEquals(
        "{\"id_token\":{\"name\":null},\"userinfo\":{\"email\":{\"essential\":true}}}",
        request.canonicalJson());
    assertEquals(request, OidcClaimsRequest.parse(request.canonicalJson()));
  }

  @Test
  void consentCoverageIsDestinationAndEssentialnessAware() {
    var granted =
        OidcClaimsRequest.parse(
            "{\"id_token\":{\"email\":null},\"userinfo\":{\"name\":null}}");
    var idTokenClaim = OidcClaimsRequest.parse("{\"id_token\":{\"email\":null}}");
    var userInfoClaim = OidcClaimsRequest.parse("{\"userinfo\":{\"email\":null}}");
    var essentialEmail =
        OidcClaimsRequest.parse(
            "{\"id_token\":{\"email\":{\"essential\":true}}}");

    assertTrue(granted.contains(idTokenClaim));
    assertFalse(granted.contains(userInfoClaim));
    assertFalse(granted.contains(essentialEmail));
    assertTrue(granted.union(essentialEmail).contains(essentialEmail));
  }

  @Test
  void rejectsDuplicatesMalformedQualifiersAndTrailingJson() {
    for (String json :
        List.of(
            "{\"userinfo\":{\"email\":null,\"email\":null}}",
            "{\"userinfo\":{\"email\":{\"essential\":true,\"value\":true}}}",
            "{\"userinfo\":{\"email\":{\"essential\":1}}}",
            "{\"userinfo\":{\"email\":{\"value\":\"a\",\"values\":[\"a\"]}}}",
            "{\"userinfo\":{\"email\":{\"values\":[]}}}",
            "{\"userinfo\":{\"email\":{\"values\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\"]}}}",
            "{\"userinfo\":{\"email_verified\":{\"value\":\"true\"}}}",
            "{\"userinfo\":{\"email_verified\":{\"values\":[true,\"false\"]}}}",
            "{\"id_token\":{\"name\":null}} {}",
            "[]",
            "{\"id_token\":null}",
            "{\"id_token\":{\"email\":null,\"email_verified\":null,\"name\":null,\"preferred_username\":null,\"sub\":null}}")) {
      assertEquals(
          "invalid_request",
          assertThrows(OidcClaimsRequest.RequestException.class, () -> OidcClaimsRequest.parse(json))
              .oauthError(),
          json);
    }
  }

  @Test
  void rejectsBlankAndOversizedRequestsButTreatsMissingParameterAsEmpty() {
    assertTrue(OidcClaimsRequest.parse(null).isEmpty());
    for (String json : List.of("", " \n ", "\"" + "x".repeat(OidcClaimsRequest.MAX_JSON_BYTES) + "\""))
      assertThrows(OidcClaimsRequest.RequestException.class, () -> OidcClaimsRequest.parse(json));
  }

  @Test
  void ignoresUnrecognizedClaimsAndQualifierMembers() {
    var request =
        OidcClaimsRequest.parse(
            "{\"userinfo\":{\"roles\":null},\"id_token\":{\"sub\":null}} ");

    assertTrue(request.isEmpty());
    assertNull(request.canonicalJson());
  }

  @Test
  void appliesValueAndValuesConstraintsWithoutTurningEssentialIntoAnError() {
    var request =
        OidcClaimsRequest.parse(
            "{\"id_token\":{\"email\":{\"essential\":true,\"value\":\"a@example.test\","
                + "\"ignored_extension\":true},\"name\":{\"values\":[\"Alice\",\"A. Example\"]}}}");
    var available = java.util.Map.<String, Object>of("email", "a@example.test", "name", "Bob");

    assertEquals(
        java.util.Map.of("email", "a@example.test"), request.select("id_token", available));
    assertEquals(
        "{\"id_token\":{\"email\":{\"essential\":true,\"value\":\"a@example.test\"},"
            + "\"name\":{\"values\":[\"Alice\",\"A. Example\"]}}}",
        request.canonicalJson());
  }

  @Test
  void aRequestedSubjectValueIsCheckedWithoutReplacingTheProtocolSubject() {
    var request =
        OidcClaimsRequest.parse("{\"id_token\":{\"sub\":{\"value\":\"pairwise-user\"}}}");

    assertTrue(request.isEmpty() == false);
    assertTrue(request.subjectMatches("pairwise-user"));
    assertFalse(request.subjectMatches("another-user"));
    assertEquals(
        "{\"id_token\":{\"sub\":{\"value\":\"pairwise-user\"}}}",
        request.canonicalJson());
  }

  @Test
  void subjectConstraintsForBothDestinationsMustMatch() {
    var request =
        OidcClaimsRequest.parse(
            "{\"id_token\":{\"sub\":{\"value\":\"pairwise-user\"}},"
                + "\"userinfo\":{\"sub\":{\"values\":[\"pairwise-user\",\"other\"]}}}");

    assertFalse(request.isEmpty());
    assertTrue(request.subjectMatches("pairwise-user"));
    assertFalse(request.subjectMatches("other"));
    assertEquals(
        "{\"id_token\":{\"sub\":{\"value\":\"pairwise-user\"}},"
            + "\"userinfo\":{\"sub\":{\"values\":[\"pairwise-user\",\"other\"]}}}",
        request.canonicalJson());
  }

  @Test
  void restrictToFiltersOptionalClaimsButPreservesSubjectConstraints() {
    var request =
        OidcClaimsRequest.parse(
            "{\"id_token\":{\"email\":null,\"sub\":{\"value\":\"user\"}},"
                + "\"userinfo\":{\"name\":null,\"sub\":{\"value\":\"user\"}}}");

    var restricted = request.restrictTo(List.of("name"));
    assertEquals(List.of("name"), restricted.all().stream().toList());
    assertTrue(restricted.subjectMatches("user"));
    assertFalse(restricted.subjectMatches("different"));
    assertEquals(
        "{\"id_token\":{\"sub\":{\"value\":\"user\"}},"
            + "\"userinfo\":{\"name\":null,\"sub\":{\"value\":\"user\"}}}",
        restricted.canonicalJson());

    var withoutSubject = OidcClaimsRequest.parse("{\"id_token\":{\"email\":null}}")
        .restrictTo(List.of());
    assertTrue(withoutSubject.isEmpty());
    assertNull(withoutSubject.canonicalJson());
  }

  @Test
  void booleanValuesAndMissingAvailableClaimsAreFilteredByExactMatch() {
    var request =
        OidcClaimsRequest.parse(
            "{\"userinfo\":{\"email_verified\":{\"value\":true},\"name\":null}}");

    assertEquals(
        java.util.Map.of("email_verified", true, "name", "Alice"),
        request.select("userinfo", java.util.Map.of("email_verified", true, "name", "Alice")));
    assertEquals(
        java.util.Map.of("name", "Alice"),
        request.select("userinfo", java.util.Map.of("email_verified", false, "name", "Alice")));
    assertTrue(request.select("userinfo", java.util.Map.of()).isEmpty());
    assertThrows(
        IllegalArgumentException.class,
        () -> request.select("unknown", java.util.Map.of("name", "Alice")));
  }

  @Test
  void validatesClientAllowlistAndScopeSyntaxWithoutExpandingTheRequestedScopes() {
    assertEquals(
        "invalid_request",
        assertThrows(
                OidcClaimsRequest.RequestException.class,
                () ->
                    OidcClaimsRequest.validate(
                        "{\"userinfo\":{\"email\":null}}", List.of("name"), "openid email"))
            .oauthError());
    assertEquals(
        List.of("email"),
        OidcClaimsRequest.validate(
                "{\"userinfo\":{\"email\":null}}", List.of("email"), "openid")
            .all()
            .stream()
            .toList());
    assertEquals(
        "invalid_scope",
        assertThrows(
                OidcClaimsRequest.RequestException.class,
                () ->
                    OidcClaimsRequest.validate(
                        "{\"userinfo\":{\"email\":null}}", List.of("email"), ""))
            .oauthError());
  }

  @Test
  void validatesAndNormalizesOnlyTheSupportedClientAllowlist() {
    assertEquals(java.util.Set.of(), OidcClaimsRequest.validateAllowedClaims(null));
    assertEquals(java.util.Set.of(), OidcClaimsRequest.validateAllowedClaims(List.of()));
    assertEquals(
        java.util.Set.of("email", "name"),
        OidcClaimsRequest.validateAllowedClaims(List.of("email", "name")));
    for (List<String> claims :
        List.of(
            List.of("email", "name", "email_verified", "preferred_username", "duplicate"),
            List.of("roles"),
            List.of("name", "name")))
      assertThrows(
          OidcClaimsRequest.RequestException.class,
          () -> OidcClaimsRequest.validateAllowedClaims(claims));
    assertThrows(
        OidcClaimsRequest.RequestException.class,
        () -> OidcClaimsRequest.validateAllowedClaims(java.util.Arrays.asList("name", null)));
  }
}
