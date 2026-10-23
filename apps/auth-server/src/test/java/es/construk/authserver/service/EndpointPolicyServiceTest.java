package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.EndpointPolicyRepository;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

class EndpointPolicyServiceTest {
  private EndpointPolicy policy(String path, boolean granted) {
    App app = new App();
    app.setCode("GLOBAL");
    Audience aud = new Audience();
    aud.setApp(app);
    aud.setAud("GLOBAL_ADMIN");
    EndpointPolicy policy = new EndpointPolicy();
    policy.setPathPattern(path);
    policy.setHttpMethod(HttpMethodPolicy.GET);
    policy.setAudience(aud);
    if (granted) {
      Role role = new Role();
      role.setName("auditor");
      role.setApp(app);
      RolePermission permission = new RolePermission();
      permission.setRole(role);
      policy.getRolePermissions().add(permission);
    }
    return policy;
  }

  private final UsernamePasswordAuthenticationToken auth =
      UsernamePasswordAuthenticationToken.authenticated(
          "user", "unused", List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_auditor")));

  private MockHttpServletRequest request() {
    var request = new MockHttpServletRequest("GET", "/admin/reports/private");
    request.setServletPath("/admin/reports/private");
    return request;
  }

  @Test
  void removingPolicyTakesEffectOnTheNextRequest() {
    var repo = mock(EndpointPolicyRepository.class);
    when(repo.findEnabledByAudience("GLOBAL_ADMIN"))
        .thenReturn(List.of(policy("/admin/reports/**", true)))
        .thenReturn(List.of());
    var service = new EndpointPolicyService(repo);
    assertTrue(service.allows("GLOBAL_ADMIN", request(), auth));
    assertFalse(service.allows("GLOBAL_ADMIN", request(), auth));
  }

  @Test
  void specificDenialTakesPrecedenceOverBroadGrant() {
    var repo = mock(EndpointPolicyRepository.class);
    when(repo.findEnabledByAudience("GLOBAL_ADMIN"))
        .thenReturn(List.of(policy("/admin/**", true), policy("/admin/reports/private", false)));
    assertFalse(new EndpointPolicyService(repo).allows("GLOBAL_ADMIN", request(), auth));
  }
}
