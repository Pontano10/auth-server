package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.entity.Client;
import java.util.*;
import org.junit.jupiter.api.Test;

class AccessTokenClaimsTest {
  private final Client client = new Client("c");

  private Map<String, Object> merge(Map<String, Object> first, Map<String, Object> second) {
    return AccessTokenClaims.merge(
        List.of((c, u, s, a) -> first, (c, u, s, a) -> second),
        client,
        "subject",
        "openid",
        "resource");
  }

  @Test
  void distinctExtensionsKeepTheirAudienceContextAndCannotMutateTheSourceMap() {
    Map<String, Object> original = new HashMap<>(Map.of("urn:example:department", "engineering"));
    AccessTokenClaimsCustomizer contextual =
        (c, subject, scope, audience) -> {
          assertSame(client, c);
          assertEquals("subject", subject);
          assertEquals("openid", scope);
          assertEquals("resource", audience);
          return Map.of("urn:example:resource", audience);
        };
    var result =
        AccessTokenClaims.merge(
            List.of((c, u, s, a) -> original, contextual), client, "subject", "openid", "resource");
    assertEquals(
        Map.of("urn:example:department", "engineering", "urn:example:resource", "resource"),
        result);
    result.put("other", true);
    assertEquals(1, original.size());
    assertTrue(
        AccessTokenClaims.merge(List.of(), client, "subject", "openid", "resource").isEmpty());
  }

  @Test
  void protectedClaimsAndFabricatedAuthenticationEvidenceAreRejected() {
    for (String name :
        List.of(
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nbf",
            "jti",
            "client_id",
            "scope",
            "cnf",
            "auth_time",
            "amr",
            "acr",
            "sid",
            "email_verified")) {
      assertThrows(
          IllegalStateException.class, () -> merge(Map.of(name, "forged"), Map.of()), name);
    }
  }

  @Test
  void collisionsAbortIndependentlyOfOrderIncludingTheBuiltinAuthorizationClaim() {
    for (String name : List.of("urn:example:department", ApplicationAccessClaims.CLAIM)) {
      var first = Map.<String, Object>of(name, List.of("ROLE_APP_user"));
      var second = Map.<String, Object>of(name, List.of("ROLE_GLOBAL_superadmin"));
      assertThrows(IllegalStateException.class, () -> merge(first, second));
      assertThrows(IllegalStateException.class, () -> merge(second, first));
      assertThrows(IllegalStateException.class, () -> merge(first, first));
    }
  }

  @Test
  void invalidExtensionsAbortRatherThanSilentlyDroppingClaims() {
    assertThrows(IllegalStateException.class, () -> merge(null, Map.of()));
    for (String name : Arrays.asList(null, "", " ")) {
      Map<String, Object> claims = new HashMap<>();
      claims.put(name, "value");
      assertThrows(IllegalStateException.class, () -> merge(claims, Map.of()));
    }
    Map<String, Object> claims = new HashMap<>();
    claims.put("urn:example:department", null);
    assertThrows(IllegalStateException.class, () -> merge(claims, Map.of()));
  }
}
