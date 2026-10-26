package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

class DynamicAuthConfigurerTest {

  @Test
  void liveAuthorizationObservesRuleRemovalAndDeniesUnknownRoutes() {
    lombok.val request =
        new org.springframework.mock.web.MockHttpServletRequest("GET", "/api/private");
    request.setServletPath("/api/private");
    lombok.val authentication =
        org.springframework.security.authentication.UsernamePasswordAuthenticationToken
            .authenticated(
                "user",
                "unused",
                Compat.list(
                    new org.springframework.security.core.authority.SimpleGrantedAuthority(
                        "ROLE_A")));
    org.junit.jupiter.api.Assertions.assertTrue(
        DynamicAuthConfigurer.allows(
            Compat.list(new SecurityRuleDto("/api/**", "GET", Compat.list("ROLE_A"))),
            authentication,
            request));
    org.junit.jupiter.api.Assertions.assertFalse(
        DynamicAuthConfigurer.allows(Compat.list(), authentication, request));
    org.junit.jupiter.api.Assertions.assertFalse(
        DynamicAuthConfigurer.allows(
            Compat.list(new SecurityRuleDto("/other/**", "GET", Compat.list("ROLE_A"))),
            authentication,
            request));
  }

  @Test
  void resolveHttpMethodNormalizesMethodName() {
    assertEquals(HttpMethod.GET, DynamicAuthConfigurer.resolveHttpMethod(" get "));
    assertNull(DynamicAuthConfigurer.resolveHttpMethod("invalid"));
  }

  @Test
  void normalizeAuthoritiesTrimsAndDeduplicates() {
    String[] authorities =
        DynamicAuthConfigurer.normalizeAuthorities(
            Compat.list(" ROLE_ADMIN ", "ROLE_ADMIN", "ROLE_USER", " "));

    assertArrayEquals(new String[] {"ROLE_ADMIN", "ROLE_USER"}, authorities);
  }
}
