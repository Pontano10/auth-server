package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.security.MfaFactor;
import java.time.Instant;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Edge cases of the method catalogue and of the sign-in evidence that flows do not reach. */
class MfaEvidenceUnitTest {

  @Test
  void aPasskeyIsAKeyOnlyWhenItsTransportsAreAllExternal() {
    assertEquals(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.passkeyKind(null));
    assertEquals(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.passkeyKind("[]"));
    assertEquals(MfaFactor.WEBAUTHN_KEY, MfaFactor.passkeyKind("[\"usb\"]"));
    assertEquals(MfaFactor.WEBAUTHN_KEY, MfaFactor.passkeyKind("[\"NFC\"]"));
    assertEquals(MfaFactor.WEBAUTHN_KEY, MfaFactor.passkeyKind("[\"ble\"]"));
    assertEquals(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.passkeyKind("[\"usb\",\"internal\"]"));
    assertEquals(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.passkeyKind("[\"nfc\",\"hybrid\"]"));
    assertEquals(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.passkeyKind("[\"internal\"]"));
  }

  @Test
  void anOldMethodNameMapsToTheMethodsItStandsFor() {
    assertEquals(List.of(), MfaFactor.ofMethod(null));
    assertEquals(
        List.of(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.WEBAUTHN_KEY), MfaFactor.ofMethod(" webauthn "));
    assertEquals(List.of(MfaFactor.TOTP), MfaFactor.ofMethod("totp"));
    assertEquals(List.of(), MfaFactor.ofMethod("SMS_CODE"), "unavailable methods are not offered");
    assertEquals(List.of(), MfaFactor.ofMethod("NOPE"));
  }

  @Test
  void theFirstFactorIsOneOfTheSignInMethods() {
    assertFalse(evidence().hasPrimaryFactor());
    assertTrue(evidence("pwd", "mfa").hasPrimaryFactor());
    assertTrue(evidence(AuthenticationEvidence.EMAIL_CODE).hasPrimaryFactor());
    assertTrue(evidence(AuthenticationEvidence.PASSKEY).hasPrimaryFactor());
    assertTrue(evidence(AuthenticationEvidence.FEDERATED).hasPrimaryFactor());
    assertFalse(evidence("mfa", "pwd").hasPrimaryFactor());
    assertNull(AuthenticationEvidence.get(null));
    assertDoesNotThrow(() -> AuthenticationEvidence.clear(null));
  }

  @Test
  void aPasswordSignInWithoutAnAccountPrincipalStartsAtEpochZero() {
    var session = new MockHttpSession();
    try {
      AuthenticationEvidence.password(session);
      assertEquals(0, AuthenticationEvidence.get(session).securityEpoch());
      SecurityContextHolder.getContext()
          .setAuthentication(new TestingAuthenticationToken("someone", "n/a"));
      AuthenticationEvidence.password(session);
      assertEquals(List.of("pwd"), AuthenticationEvidence.get(session).methods());
      assertEquals(0, AuthenticationEvidence.get(session).securityEpoch());
    } finally {
      SecurityContextHolder.clearContext();
    }
  }

  private static AuthenticationEvidence evidence(String... methods) {
    return new AuthenticationEvidence(Instant.now(), List.of(methods), 0);
  }
}
