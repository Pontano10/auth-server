package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.exception.NotImplementedException;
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

  @Test
  void aRiskStepUpAddsAFactorOnlyWherePolicyDoesNotAlreadyAsk() {
    var totp = org.mockito.Mockito.mock(es.construk.authserver.service.TotpService.class);
    var service = new MfaPolicyService(users, clients, totp, policies());
    when(users.getReferenceById("user")).thenReturn(user);
    when(clients.getReferenceById("client")).thenReturn(client);
    user.setRequireMfa(false);
    client.setRequireMfa(false);
    user.setMfaMethod(null);
    client.setMfaMethod(null);
    assertFalse(service.isMfaRequired("user", "client", false));
    assertTrue(service.isMfaRequired("user", "client", true));
    assertEquals(MfaMethod.NONE, service.methodFor("user", "client", false));
    when(totp.status("user"))
        .thenReturn(new es.construk.authserver.service.TotpService.Status(false, false));
    assertEquals(MfaMethod.EMAIL_CODE, service.methodFor("user", "client", true));
    when(totp.status("user"))
        .thenReturn(new es.construk.authserver.service.TotpService.Status(true, false));
    assertEquals(MfaMethod.TOTP, service.methodFor("user", "client", true));
    user.setRequireMfa(true);
    user.setMfaMethod("COORDINATE_CARD");
    assertEquals(MfaMethod.COORDINATE_CARD, service.methodFor("user", "client", true));
  }

  @Test
  void mfaRequirementAndMethodPrecedenceAreExplicit() {
    var service = new MfaPolicyService(users, clients, org.mockito.Mockito.mock(es.construk.authserver.service.TotpService.class), policies());
    when(users.getReferenceById("user")).thenReturn(user);
    when(clients.getReferenceById("client")).thenReturn(client);
    assertEquals("alice@example.test", service.getEmail("user"));
    for (boolean userRequired : new boolean[] {false, true})
      for (boolean clientRequired : new boolean[] {false, true}) {
        user.setRequireMfa(userRequired);
        client.setRequireMfa(clientRequired);
        assertEquals(userRequired || clientRequired, service.isMfaRequired("user", "client"));
        for (String method : Arrays.asList(null, "NONE")) {
          user.setMfaMethod(null);
          client.setMfaMethod(method);
          if (userRequired || clientRequired)
            status(409, () -> service.preferredMethod("user", "client"));
          else assertEquals(MfaMethod.NONE, service.preferredMethod("user", "client"));
        }
      }
    user.setMfaMethod("EMAIL_CODE");
    client.setMfaMethod(null);
    assertEquals(MfaMethod.EMAIL_CODE, service.preferredMethod("user", "client"));
    client.setMfaMethod("coordinate_card");
    assertEquals(MfaMethod.COORDINATE_CARD, service.preferredMethod("user", "client"));
    client.setMfaMethod("invalid");
    assertThrows(NotImplementedException.class, () -> service.preferredMethod("user", "client"));
  }

  @Test
  void aProvidersSecondFactorFitsOnlyWhereNoSpecificMethodIsConfigured() {
    var service = new MfaPolicyService(users, clients, mock(TotpService.class), policies());
    when(users.getReferenceById("user")).thenReturn(user);
    when(clients.getReferenceById("client")).thenReturn(client);
    for (String none : Arrays.asList(null, "", " ", "NONE", "none")) {
      user.setMfaMethod(none);
      client.setMfaMethod(none);
      assertTrue(service.anyMethodAccepted("user", "client"), String.valueOf(none));
    }
    user.setMfaMethod(null);
    client.setMfaMethod("EMAIL_CODE");
    assertFalse(service.anyMethodAccepted("user", "client"));
    user.setMfaMethod("TOTP");
    client.setMfaMethod(null);
    assertFalse(service.anyMethodAccepted("user", "client"));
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
