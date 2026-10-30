package es.construk.authserver.data.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import org.springframework.security.core.GrantedAuthority;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

class TokenIntrospectionResultTest {
  @Test
  void copiesAndProtectsClaimsScopesAndAuthorities() {
    var sourceClaims = new LinkedHashMap<String, Object>();
    sourceClaims.put("sub", "user-1");
    sourceClaims.put("nullable", null);
    var sourceScopes = new ArrayList<>(List.of("openid", "profile"));
    List<GrantedAuthority> sourceAuthorities =
        new ArrayList<>(List.of(new SimpleGrantedAuthority("SCOPE_openid")));

    var result =
        new TokenIntrospectionResult(
            true,
            "Bearer",
            "user-1",
            "client-1",
            "openid profile",
            Instant.MAX,
            Instant.EPOCH,
            "resource-1",
            sourceClaims,
            sourceScopes,
            sourceAuthorities);

    sourceClaims.put("new", "value");
    sourceScopes.add("email");
    sourceAuthorities.clear();

    assertEquals("user-1", result.claims().get("sub"));
    assertNull(result.claims().get("nullable"));
    assertFalse(result.claims().containsKey("new"));
    assertEquals(List.of("openid", "profile"), result.scopesList());
    assertEquals(List.of(new SimpleGrantedAuthority("SCOPE_openid")), result.authorities());
    assertThrows(UnsupportedOperationException.class, () -> result.claims().put("new", "value"));
    assertThrows(UnsupportedOperationException.class, () -> result.scopesList().add("email"));
    assertThrows(UnsupportedOperationException.class, () -> result.authorities().clear());
  }

  @Test
  void keepsNullCollectionsAndNullListElementsAsSupplied() {
    var authorities = new ArrayList<GrantedAuthority>();
    authorities.add(null);
    var result =
        new TokenIntrospectionResult(
            false, null, null, null, null, null, null, null, null, null, authorities);

    assertNull(result.claims());
    assertNull(result.scopesList());
    authorities.clear();
    assertEquals(1, result.authorities().size());
    assertNull(result.authorities().get(0));
    assertThrows(UnsupportedOperationException.class, () -> result.authorities().clear());
  }
}
