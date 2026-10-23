package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

class DynamicAuthConfigurerTest {

  @Test
  void liveAuthorizationObservesRuleRemovalAndDeniesUnknownRoutes() {
    var request = new org.springframework.mock.web.MockHttpServletRequest("GET", "/api/private");
    request.setServletPath("/api/private");
    var authentication =
        org.springframework.security.authentication.UsernamePasswordAuthenticationToken
            .authenticated(
                "user",
                "unused",
                List.of(
                    new org.springframework.security.core.authority.SimpleGrantedAuthority(
                        "ROLE_A")));
    org.junit.jupiter.api.Assertions.assertTrue(
        DynamicAuthConfigurer.allows(
            List.of(new SecurityRuleDto("/api/**", "GET", List.of("ROLE_A"))),
            authentication,
            request));
    org.junit.jupiter.api.Assertions.assertFalse(
        DynamicAuthConfigurer.allows(List.of(), authentication, request));
    org.junit.jupiter.api.Assertions.assertFalse(
        DynamicAuthConfigurer.allows(
            List.of(new SecurityRuleDto("/other/**", "GET", List.of("ROLE_A"))),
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
            List.of(" ROLE_ADMIN ", "ROLE_ADMIN", "ROLE_USER", " "));

    assertArrayEquals(new String[] {"ROLE_ADMIN", "ROLE_USER"}, authorities);
  }
}
