package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class FactorProviderRegistryTest {
  @Test
  void onlyIntegratedMethodsCanQualifyAsCurrentMfaEvidence() {
    var providers = FactorProviderRegistry.providers();
    assertEquals(4, providers.size());
    assertThrows(UnsupportedOperationException.class, providers::clear);
    for (var p : providers) {
      assertEquals(p.interactive(), FactorProviderRegistry.currentMfaMethod(p.amr()));
      if (p.id().equals("WEBAUTHN")) {
        assertTrue(p.interactive());
        assertTrue(p.phishingResistantProtocol());
        assertTrue(p.userVerificationCapable());
      }
      if (p.id().equals("RECOVERY_CODE")) assertTrue(p.contingency());
    }
    assertFalse(FactorProviderRegistry.currentMfaMethod(null));
    assertFalse(FactorProviderRegistry.currentMfaMethod("mfa"));
    assertFalse(FactorProviderRegistry.currentMfaMethod("pwd"));
  }
}
