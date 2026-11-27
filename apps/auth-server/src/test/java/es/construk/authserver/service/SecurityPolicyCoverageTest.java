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

class SecurityPolicyCoverageTest extends AdminServiceFixture {
  @Test
  void globalFallbackAndApplicationOverrideLifecycle() {
    var globals = mock(GlobalSecurityPolicyRepository.class);
    var overrides = mock(SecurityPolicyRepository.class);
    var clientPolicies = mock(ClientSecurityPolicyRepository.class);
    var effective = new SecurityPolicyService(overrides, globals, clients, clientPolicies, null);
    var service =
        new AdminSecurityPolicyService(apps, overrides, globals, effective, clients, clientPolicies);
    assertEquals(180, effective.globalDefaults().pwdMaxAgeDays());
    assertEquals(5, effective.forClient("client").maxPwdAttempts());
    assertThrows(
        es.construk.authserver.exception.UnknownClientException.class,
        () -> effective.forClient("missing"));
    assertFalse(service.getAppPolicy("APP").hasOverride());
    assertEquals(12, service.getGlobalPolicy().pwdMinLength());
    var global = new GlobalSecurityPolicyEntity();
    global.setPwdMaxAgeDays(60);
    when(globals.findById((short) 1)).thenReturn(Optional.of(global));
    assertEquals(60, effective.globalDefaults().pwdMaxAgeDays());
    assertEquals(60, service.getAppPolicy("APP").effective().pwdMaxAgeDays());
    when(overrides.save(any()))
        .thenAnswer(
            i -> {
              SecurityPolicyEntity p = i.getArgument(0);
              when(overrides.findByApp(app)).thenReturn(Optional.of(p));
              return p;
            });
    var result =
        service.upsertAppOverride(
            "APP", new SecurityPolicyConfigRequest(3, 4, 5, 6, 7, 8, " contact@example.test "));
    assertTrue(result.hasOverride());
    assertEquals(3, result.effective().maxPwdAttempts());
    assertEquals(6, effective.forApp(app).pwdMaxAgeDays());
    assertNull(
        service
            .upsertAppOverride("APP", new SecurityPolicyConfigRequest(3, 4, 5, 6, 7, 8, " "))
            .effective()
            .contactEmail());
    assertNull(
        service
            .upsertAppOverride("APP", new SecurityPolicyConfigRequest(3, 4, 5, 6, 7, 8, null))
            .effective()
            .contactEmail());
    service.deleteAppOverride("APP");
    verify(overrides).delete(any());
    status(404, () -> service.getAppPolicy("missing"));
    status(
        404,
        () ->
            service.upsertAppOverride(
                "missing", new SecurityPolicyConfigRequest(1, 1, 0, 0, 0, 0, null)));
    status(404, () -> service.deleteAppOverride("missing"));
    for (String contact : Arrays.asList(null, " ", " contact@example.test "))
      assertEquals(
          4, service.updateGlobalPolicy(globalRequest(4, 64, false, "!", contact)).pwdMinLength());
    when(globals.findById((short) 1)).thenReturn(Optional.empty());
    assertEquals(
        12, service.updateGlobalPolicy(globalRequest(12, 64, true, "!", null)).pwdMinLength());
    status(400, () -> service.updateGlobalPolicy(globalRequest(65, 64, true, "!", null)));
    for (String symbols : Arrays.asList(null, " "))
      status(400, () -> service.updateGlobalPolicy(globalRequest(12, 64, true, symbols, null)));
  }

  GlobalSecurityPolicyUpdateRequest globalRequest(
      int min, int max, boolean symbol, String symbols, String contact) {
    return new GlobalSecurityPolicyUpdateRequest(
        5, 5, 5, 180, 15, 15, contact, min, max, true, true, true, symbol, symbols);
  }
}
