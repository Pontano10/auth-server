package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.security.MfaFactor;
import es.construk.authserver.security.FactorProviderRegistry;
import es.construk.authserver.jpa.entity.FactorProof;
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
  void retainedProofsSurviveSharedSessionSerializationAndAReauthenticationClearsThem()
      throws Exception {
    var session = new MockHttpSession();
    AuthenticationEvidence.password(session, 3, "client");
    var web = new FactorProof(FactorProviderRegistry.WEBAUTHN_AMR, Instant.now(), "key", true, "policy");
    var totp = new FactorProof(FactorProviderRegistry.TOTP_AMR, Instant.now(), null, false,
        FactorProviderRegistry.TOTP_AMR);
    AuthenticationEvidence.secondFactor(session, web.getMethod(), web);
    AuthenticationEvidence.secondFactor(session, totp.getMethod(), totp);
    var original = AuthenticationEvidence.get(session);
    assertEquals(totp, original.factorProof(), "last proof remains compatible with grant storage");
    assertThrows(UnsupportedOperationException.class, () -> original.factorProofs().clear());
    var bytes = new java.io.ByteArrayOutputStream();
    try (var out = new java.io.ObjectOutputStream(bytes)) {
      out.writeObject(original);
    }
    try (var in = new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(bytes.toByteArray()))) {
      var restored = (AuthenticationEvidence) in.readObject();
      assertEquals(2, restored.factorProofs().size());
      assertEquals("key", restored.factorProofs().get(web.getMethod()).getCredentialId());
      assertEquals(3, restored.securityEpoch());
      assertEquals("client", restored.primaryClientId());
    }
    var legacy = new AuthenticationEvidence(original.authenticatedAt(), original.methods(),
        3, totp, "client", null);
    assertEquals(java.util.Set.of(totp.getMethod()), legacy.factorProofs().keySet());
    AuthenticationEvidence.password(session, 4, "other");
    assertTrue(AuthenticationEvidence.get(session).factorProofs().isEmpty());
    AuthenticationEvidence.emailCode(session, 4, "client");
    AuthenticationEvidence.secondFactor(session, FactorProviderRegistry.EMAIL_AMR);
    assertTrue(AuthenticationEvidence.get(session).secondFactors().isEmpty());
  }

  @Test
  void addingTotpKeepsThePasskeySignInIdentity() {
    var session = new MockHttpSession();
    var web = new FactorProof(FactorProviderRegistry.WEBAUTHN_AMR, Instant.now(), "key", true, "policy");
    AuthenticationEvidence.passkey(session, 0, "client", web);
    AuthenticationEvidence.secondFactor(session, FactorProviderRegistry.TOTP_AMR);
    assertTrue(AuthenticationEvidence.get(session).passkeySignIn());
    assertEquals("key", AuthenticationEvidence.get(session).factorProofs().get(web.getMethod()).getCredentialId());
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

  @Test
  void onlyACompleteRetainedPasskeyProofMakesAPasskeySignIn() {
    var at = Instant.now().minusSeconds(5);
    var proof = new FactorProof(FactorProviderRegistry.WEBAUTHN_AMR, at, "key", true, "policy");
    var methods = List.of(AuthenticationEvidence.PASSKEY, "mfa", proof.getMethod());
    assertTrue(new AuthenticationEvidence(at, methods, 0, proof).passkeySignIn());
    assertFalse(new AuthenticationEvidence(null, methods, 0, proof).passkeySignIn(), "no time");
    assertFalse(
        new AuthenticationEvidence(at, List.of("pwd", "mfa", proof.getMethod()), 0, proof)
            .passkeySignIn(),
        "a passkey after a password is a second factor, not the sign-in");
    assertFalse(new AuthenticationEvidence(at, methods, 0).passkeySignIn(), "no proof");
    var unverified = new FactorProof(proof.getMethod(), at, "key", false, "policy");
    assertFalse(new AuthenticationEvidence(at, methods, 0, unverified).passkeySignIn(), "no uv");
    var undated = new FactorProof(proof.getMethod(), null, "key", true, "policy");
    assertFalse(new AuthenticationEvidence(at, methods, 0, undated).passkeySignIn(), "no date");
    var earlier = new FactorProof(proof.getMethod(), at.minusSeconds(1), "key", true, "policy");
    assertFalse(new AuthenticationEvidence(at, methods, 0, earlier).passkeySignIn(), "earlier");
  }

  @Test
  void aProofWithoutMethodIsNotRetainedAndNeitherIsAnOutdatedFactor() {
    var unnamed = new FactorProof(null, Instant.now(), null, false, "x");
    assertTrue(new AuthenticationEvidence(Instant.now(), List.of("pwd"), 0, unnamed)
        .factorProofs().isEmpty());
    assertFalse(evidence().emailCodeSignIn());
    assertTrue(evidence(AuthenticationEvidence.EMAIL_CODE).emailCodeSignIn());
    var session = new MockHttpSession();
    AuthenticationEvidence.secondFactor(session, FactorProviderRegistry.TOTP_AMR);
    assertNull(AuthenticationEvidence.get(session), "no sign-in to add a factor to");
    AuthenticationEvidence.password(session, 0, "client");
    AuthenticationEvidence.secondFactor(session, "sms");
    var e = AuthenticationEvidence.get(session);
    assertEquals(List.of("pwd", "mfa", "sms"), e.methods(), "the method is still recorded");
    assertTrue(e.factorProofs().isEmpty(), "but no proof is kept for a method no longer offered");
  }

  private static AuthenticationEvidence evidence(String... methods) {
    return new AuthenticationEvidence(Instant.now(), List.of(methods), 0);
  }
}
