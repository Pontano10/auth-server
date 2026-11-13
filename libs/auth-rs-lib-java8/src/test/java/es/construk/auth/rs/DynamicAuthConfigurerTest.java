package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.context.support.StaticApplicationContext;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.ObjectPostProcessor;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;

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
  void bothRuleOverloadsUsePathPatternRestCaptureBeforeBroaderRules() throws Exception {
    List<SecurityRuleDto> rules =
        Compat.list(
            new SecurityRuleDto("/api/admin/{*rest}", "GET", Compat.list("ROLE_ADMIN")),
            new SecurityRuleDto("/api/**", "GET", Compat.list("ROLE_USER")));

    for (boolean livePolicy : new boolean[] {true, false}) {
      AuthorizationFilter filter = authorizationFilter(rules, livePolicy);
      assertFalse(
          isGranted(filter, multisegmentRequest("GET"), authentication("ROLE_USER")),
          "the narrow multisegment rule must deny before the broader role rule");
      assertTrue(isGranted(filter, multisegmentRequest("GET"), authentication("ROLE_ADMIN")));
      assertTrue(
          isGranted(filter, request("GET", "/api/orders/42"), authentication("ROLE_USER")));
      assertFalse(
          isGranted(filter, multisegmentRequest("POST"), authentication("ROLE_ADMIN")));
    }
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

  private static AuthorizationFilter authorizationFilter(
      List<SecurityRuleDto> rules, boolean livePolicy) throws Exception {
    ObjectPostProcessor<Object> objectPostProcessor =
        new ObjectPostProcessor<Object>() {
          @Override
          public <O extends Object> O postProcess(O object) {
            return object;
          }
        };
    AuthenticationManagerBuilder authenticationManagerBuilder =
        new AuthenticationManagerBuilder(objectPostProcessor);
    StaticApplicationContext applicationContext = new StaticApplicationContext();
    Map<Class<?>, Object> sharedObjects = new HashMap<>();
    sharedObjects.put(ApplicationContext.class, applicationContext);
    HttpSecurity http = new HttpSecurity(objectPostProcessor, authenticationManagerBuilder, sharedObjects);
    http.authenticationManager(authentication -> authentication);
    http.authorizeHttpRequests(
        authz -> {
          if (livePolicy) {
            EndpointPolicyClient client = mock(EndpointPolicyClient.class);
            when(client.currentRules()).thenReturn(rules);
            DynamicAuthConfigurer.applyRules(authz, client);
          } else {
            DynamicAuthConfigurer.applyRules(authz, rules);
          }
        });
    DefaultSecurityFilterChain chain = http.build();
    return chain.getFilters().stream()
        .filter(AuthorizationFilter.class::isInstance)
        .map(AuthorizationFilter.class::cast)
        .findFirst()
        .orElseThrow(() -> new AssertionError("authorization filter was not configured"));
  }

  private static boolean isGranted(
      AuthorizationFilter filter, HttpServletRequest request, Authentication authentication) {
    AuthorizationDecision decision =
        filter.getAuthorizationManager().check(() -> authentication, request);
    return decision != null && decision.isGranted();
  }

  private static MockHttpServletRequest multisegmentRequest(String method) {
    MockHttpServletRequest request =
        new MockHttpServletRequest(method, "/ctx/api/admin/users/42");
    request.setContextPath("/ctx");
    request.setServletPath("/api/admin");
    request.setPathInfo("/users/42");
    return request;
  }

  private static MockHttpServletRequest request(String method, String path) {
    MockHttpServletRequest request = new MockHttpServletRequest(method, "/ctx" + path);
    request.setContextPath("/ctx");
    request.setServletPath(path);
    return request;
  }

  private static Authentication authentication(String authority) {
    return UsernamePasswordAuthenticationToken.authenticated(
        "user", "unused", Compat.list(new SimpleGrantedAuthority(authority)));
  }
}
