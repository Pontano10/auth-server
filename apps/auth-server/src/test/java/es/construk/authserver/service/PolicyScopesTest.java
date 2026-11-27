package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.*;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.SecurityPolicyService;
import java.util.*;
import org.junit.jupiter.api.Test;

/** Precedence client > app > global, guardrails and per-scope MFA. */
class PolicyScopesTest extends AdminServiceFixture {
  final GlobalSecurityPolicyRepository globals = mock(GlobalSecurityPolicyRepository.class);
  final SecurityPolicyRepository appPolicies = mock(SecurityPolicyRepository.class);
  final ClientSecurityPolicyRepository clientPolicies = mock(ClientSecurityPolicyRepository.class);

  @org.junit.jupiter.api.BeforeEach
  void clientExists() {
    lenient().when(clients.existsById("client")).thenReturn(true);
  }

  SecurityPolicyService policies() {
    return new SecurityPolicyService(appPolicies, globals, clients, clientPolicies, null);
  }

  AdminSecurityPolicyService admin() {
    return new AdminSecurityPolicyService(
        apps, appPolicies, globals, policies(), clients, clientPolicies);
  }

  @Test
  void clientBeatsAppBeatsGlobalAndEmptyFieldsInherit() {
    var global = new GlobalSecurityPolicyEntity();
    global.setMaxPwdAttempts(7);
    global.setPwdHistorySize(9);
    when(globals.findById((short) 1)).thenReturn(Optional.of(global));
    var appRow = new SecurityPolicyEntity();
    appRow.setMaxPwdAttempts(4);
    appRow.setPwdHistorySize(1); // ignored: history is global
    appRow.setPwdMaxAgeDays(90);
    when(appPolicies.findByApp(app)).thenReturn(Optional.of(appRow));
    var svc = policies();
    assertEquals(4, svc.forClient("client").maxPwdAttempts(), "app beats global");
    assertEquals(9, svc.forClient("client").pwdHistorySize(), "history is always global");

    var own = new ClientSecurityPolicyEntity();
    own.setClientId("client");
    own.setMaxPwdAttempts(3);
    when(clientPolicies.findById("client")).thenReturn(Optional.of(own));
    assertEquals(3, svc.forClient("client").maxPwdAttempts(), "client beats app");
    assertEquals(90, svc.forClient("client").pwdMaxAgeDays(), "unset client field inherits the app");
  }

  @Test
  void guardrailsClampEffectiveValuesAndRejectOverrides() {
    var global = new GlobalSecurityPolicyEntity();
    global.setGuardAttemptsMin(3);
    global.setGuardAttemptsMax(10);
    global.setGuardLockMinutesMin(5);
    global.setGuardMaxAgeDaysCap(365);
    when(globals.findById((short) 1)).thenReturn(Optional.of(global));
    var own = new ClientSecurityPolicyEntity();
    own.setMaxPwdAttempts(50);
    own.setLockPwdMinutes(1);
    own.setPwdMaxAgeDays(0); // "never expires" is above a cap
    when(clientPolicies.findById("client")).thenReturn(Optional.of(own));
    var eff = policies().forClient("client");
    assertEquals(10, eff.maxPwdAttempts());
    assertEquals(5, eff.lockPwdMinutes());
    assertEquals(365, eff.pwdMaxAgeDays());

    var service = admin();
    status(400, () -> service.upsertClientOverride("client", new ClientSecurityPolicyRequest(2, null, null, null, null, null)));
    status(400, () -> service.upsertClientOverride("client", new ClientSecurityPolicyRequest(null, null, 0, null, null, null)));
    status(
        400,
        () ->
            service.upsertAppOverride("APP", new SecurityPolicyConfigRequest(5, 5, 5, 400, 15, 15, null)));
    status(404, () -> service.upsertClientOverride("missing", new ClientSecurityPolicyRequest(5, null, null, null, null, null)));
  }

  @Test
  void globalMfaFloorCannotBeLoweredByAnApplicationOrClient() {
    var global = new GlobalSecurityPolicyEntity();
    global.setGuardRequireMfa(true);
    when(globals.findById((short) 1)).thenReturn(Optional.of(global));
    var service = admin();
    status(
        400,
        () ->
            service.upsertClientOverride(
                "client", new ClientSecurityPolicyRequest(null, null, null, null, null, false)));
    var own = new ClientSecurityPolicyEntity();
    own.setRequireMfa(false);
    when(clientPolicies.findById("client")).thenReturn(Optional.of(own));
    assertTrue(policies().forClient("client").requireMfa(), "floor still applies to old rows");
  }

  @Test
  void clientOverrideLifecycle() {
    when(clientPolicies.save(any()))
        .thenAnswer(
            i -> {
              ClientSecurityPolicyEntity e = i.getArgument(0);
              when(clientPolicies.findById("client")).thenReturn(Optional.of(e));
              return e;
            });
    var service = admin();
    assertFalse(service.getClientPolicy("client").hasOverride());
    var view =
        service.upsertClientOverride(
            "client", new ClientSecurityPolicyRequest(8, null, 30, null, null, true));
    assertTrue(view.hasOverride());
    assertEquals(8, view.effective().maxPwdAttempts());
    assertEquals(30, view.effective().pwdMaxAgeDays());
    assertTrue(view.effective().requireMfa());
    assertNull(view.override().maxMfaAttempts());
    service.deleteClientOverride("client");
    verify(clientPolicies).delete(any());
    status(404, () -> service.getClientPolicy("missing"));
    status(404, () -> service.deleteClientOverride("missing"));
  }
}
