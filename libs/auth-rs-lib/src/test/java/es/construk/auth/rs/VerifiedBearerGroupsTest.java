package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class VerifiedBearerGroupsTest {
  private static VerifiedBearer bearer(Set<String> scopes, Object groups) {
    return new VerifiedBearer("u1", "web", List.of("api"), scopes, Instant.now(),
        groups == null ? Map.of() : Map.of(VerifiedBearer.GROUPS_CLAIM, groups));
  }

  @Test
  void theActiveGroupComesFromTheScopeAndItsAttributesFromTheClaim() {
    var b = bearer(Set.of("openid", "attributes", "group:dipu-cadiz"), List.of(
        Map.of("slug", "dipu-cadiz", "name", "Diputación de Cádiz", "attributes", Map.of("pool", "dipu_cadiz")),
        Map.of("name", "sin código"),
        "basura"));
    assertEquals("dipu-cadiz", b.activeGroup().orElseThrow());
    assertEquals(1, b.groups().size());
    assertEquals("dipu_cadiz", b.activeGroupDetails().orElseThrow().attributes().get("pool"));
  }

  @Test
  void withoutOneOrWithSeveralThereIsNoActiveGroup() {
    var none = bearer(Set.of("openid"), List.of(Map.of("slug", "a"), Map.of("slug", "b")));
    assertTrue(none.activeGroup().isEmpty());
    assertEquals(List.of("a", "b"), none.groups().stream().map(VerifiedBearer.Group::slug).toList());
    assertTrue(bearer(Set.of("group:a", "group:b"), null).activeGroup().isEmpty());
    assertTrue(bearer(Set.of("group:"), null).activeGroup().isEmpty());
    assertTrue(bearer(Set.of("group:x"), null).activeGroupDetails().isEmpty());
  }
}
