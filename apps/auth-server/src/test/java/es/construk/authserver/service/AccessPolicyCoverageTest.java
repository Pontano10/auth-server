package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;

class AccessPolicyCoverageTest extends AdminServiceFixture {
  @Test
  void managementAccessRequiresAssignedApplicationAndCorrectGlobalRole() {
    var pairwiseSubjects = mock(PairwiseSubjectService.class);
    when(pairwiseSubjects.internalUserId(anyString(), anyString()))
        .thenAnswer(i -> i.getArgument(1));
    var service = new AppManagementAccessService(managers, pairwiseSubjects);
    assertFalse(service.isAdmin(null));
    assertFalse(service.isSuperadmin(null));
    assertNull(service.currentUserId(null));
    status(401, () -> service.requireCanManageApp("APP"));
    auth("user", "ROLE_GLOBAL_user");
    status(403, () -> service.requireCanManageApp("APP"));
    auth("user", "ROLE_GLOBAL_admin");
    status(403, () -> service.requireCanManageApp("GLOBAL"));
    status(403, () -> service.requireCanManageApp("APP"));
    when(managers.existsByApp_CodeAndUser_UserId("APP", "user")).thenReturn(true);
    service.requireCanManageApp("APP");
    status(403, () -> service.requireCanManageApp("OTHER"));
    auth(" ", "ROLE_GLOBAL_admin");
    status(403, () -> service.requireCanManageApp("APP"));
    Authentication missingName = mock(Authentication.class);
    doReturn(List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_admin")))
        .when(missingName)
        .getAuthorities();
    SecurityContextHolder.getContext().setAuthentication(missingName);
    status(403, () -> service.requireCanManageApp("APP"));
    auth("user", "ROLE_GLOBAL_superadmin");
    service.requireCanManageApp("GLOBAL");
    assertTrue(service.isSuperadmin(SecurityContextHolder.getContext().getAuthentication()));
    for (Object sub : List.of("subject", " ", 123)) {
      var principal =
          new DefaultOAuth2AuthenticatedPrincipal(
              "fallback", Map.of("sub", sub, "client_id", "client"), List.of());
      var a = new UsernamePasswordAuthenticationToken(principal, null, List.of());
      assertEquals(sub.equals("subject") ? "subject" : null, service.currentUserId(a));
    }
  }

  @Test
  void provisioningCannotReachGlobalOrAnotherApplication() {
    var properties = new es.construk.authserver.config.OidcProperties();
    properties.setProvisioningClients(List.of("client"));
    var service = new ProvisioningAccessService(clients, properties);
    assertFalse(service.canAccessApp(null, "APP"));
    var anonymous = new UsernamePasswordAuthenticationToken("client", "secret");
    assertFalse(service.canAccessApp(anonymous, "APP"));
    assertFalse(service.canAccessApp(auth("client", "OTHER"), "APP"));
    assertFalse(service.canAccessApp(auth("client", "CLIENT:client"), "GLOBAL"));
    assertTrue(service.canAccessApp(auth("client", "CLIENT:client"), "APP"));
    assertFalse(service.canAccessApp(auth("client", "CLIENT:client"), "OTHER"));
    client.setApp(null);
    assertFalse(service.canAccessApp(auth("client", "CLIENT:client"), "APP"));
    assertFalse(service.canAccessApp(auth("missing", "CLIENT:client"), "APP"));
    assertTrue(service.canAccessApp(auth("client", "ROLE_GLOBAL_superadmin"), "GLOBAL"));
  }

  Authentication auth(String user, String authority) {
    var a =
        new UsernamePasswordAuthenticationToken(
            user, null, List.of(new SimpleGrantedAuthority(authority)));
    SecurityContextHolder.getContext().setAuthentication(a);
    return a;
  }

  private es.construk.authserver.security.SecurityPolicyService policies() {
    var policies = org.mockito.Mockito.mock(es.construk.authserver.security.SecurityPolicyService.class);
    when(policies.forClient(org.mockito.ArgumentMatchers.any()))
        .thenReturn(new es.construk.authserver.security.SecurityPolicy(5, 5, 5, 180, 15, 15, null));
    return policies;
  }
}
