package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import org.junit.jupiter.api.Test;

/** P2.18: `acr_values=urn:construk:acr:mfa` asks for TOTP whenever the person has it. */
class MfaPolicyStrongFactorTest {
  private final UserRepository users = mock(UserRepository.class);
  private final ClientRepository clients = mock(ClientRepository.class);
  private final TotpService totp = mock(TotpService.class);
  private final es.construk.authserver.security.SecurityPolicyService policies =
      mock(es.construk.authserver.security.SecurityPolicyService.class, RETURNS_DEEP_STUBS);
  private final MfaPolicyService service = new MfaPolicyService(users, clients, totp, policies);

  private void given(boolean totpEnabled) {
    var user = new User();
    var client = new Client("c");
    client.setRequireMfa(true);
    client.setMfaMethod("EMAIL_CODE");
    when(users.getReferenceById("u")).thenReturn(user);
    when(clients.getReferenceById("c")).thenReturn(client);
    when(totp.status("u")).thenReturn(new TotpService.Status(totpEnabled, false));
  }

  @Test
  void theStrongClassTurnsAMailedCodePolicyIntoTotpWhenThePersonHasIt() {
    given(true);
    assertEquals(MfaMethod.EMAIL_CODE, service.methodFor("u", "c", false, false));
    assertEquals(MfaMethod.TOTP, service.methodFor("u", "c", false, true));
  }

  @Test
  void withoutTotpTheUsualMethodAppliesAndTheAcrStaysTruthful() {
    given(false);
    assertEquals(MfaMethod.EMAIL_CODE, service.methodFor("u", "c", true, true));
  }

  @Test
  void theStrongClassNeverSwapsAPasskeyTheClientFixedForTotp() {
    given(true);
    clients.getReferenceById("c").setMfaMethod("WEBAUTHN");
    assertEquals(MfaMethod.WEBAUTHN, service.methodFor("u", "c", false, true));
  }

  @Test
  void theStrongClassNeverSwapsAPasskeyTheUserFixedForTotp() {
    given(true);
    var user = users.getReferenceById("u");
    user.setRequireMfa(true);
    user.setMfaMethod("WEBAUTHN");
    assertEquals(MfaMethod.WEBAUTHN, service.methodFor("u", "c", false, true));
  }

  @Test
  void theStrongClassUsesTotpWhenMfaIsRequiredWithNoMethodConfigured() {
    given(true);
    var client = clients.getReferenceById("c");
    client.setMfaMethod(null);
    var user = users.getReferenceById("u");
    user.setRequireMfa(true);
    assertEquals(MfaMethod.TOTP, service.methodFor("u", "c", false, true));
  }

  // === ASVS 6.3.6: the mailed code may be switched off as second factor ===

  private final AdminEmailMfaService emailMfa = mock(AdminEmailMfaService.class);
  private final es.construk.authserver.jpa.repository.PasskeyCredentialRepository passkeys =
      mock(es.construk.authserver.jpa.repository.PasskeyCredentialRepository.class);
  private final MfaPolicyService strict =
      new MfaPolicyService(users, clients, totp, policies, emailMfa, passkeys);

  @Test
  void withoutTheMailedCodeTotpOrAPasskeyIsUsedInstead() {
    given(true);
    when(emailMfa.allowedFor("c")).thenReturn(false);
    assertEquals(MfaMethod.TOTP, strict.preferredMethod("u", "c"));
    when(totp.status("u")).thenReturn(new TotpService.Status(false, false));
    when(passkeys.findByUserIdAndRevokedAtIsNull("u"))
        .thenReturn(java.util.List.of(new es.construk.authserver.jpa.entity.PasskeyCredential()));
    assertEquals(MfaMethod.WEBAUTHN, strict.preferredMethod("u", "c"));
    assertEquals(false, strict.strongFactorMissing("u", "c", false, false));
  }

  @Test
  void withoutTheMailedCodeAndNoStrongFactorTheSignInAsksToEnrolOne() {
    given(false);
    when(emailMfa.allowedFor("c")).thenReturn(false);
    when(passkeys.findByUserIdAndRevokedAtIsNull("u")).thenReturn(java.util.List.of());
    org.junit.jupiter.api.Assertions.assertThrows(
        MfaPolicyService.StrongFactorRequiredException.class,
        () -> strict.preferredMethod("u", "c"));
    assertEquals(true, strict.strongFactorMissing("u", "c", false, false));
    // With the switch on, the mailed code keeps working as before.
    when(emailMfa.allowedFor("c")).thenReturn(true);
    assertEquals(MfaMethod.EMAIL_CODE, strict.preferredMethod("u", "c"));
  }

  @Test
  void aRiskStepUpNeverBlocksWhenNoFactorIsAllowed() {
    var user = new User();
    user.setEmail("u@test.local");
    when(users.getReferenceById("u")).thenReturn(user);
    when(clients.getReferenceById("c")).thenReturn(new Client("c"));
    when(totp.status("u")).thenReturn(new TotpService.Status(false, false));
    when(policies.forClient("c").requireMfa()).thenReturn(false);
    when(emailMfa.allowedFor("c")).thenReturn(false);
    assertEquals(MfaMethod.NONE, strict.methodFor("u", "c", true));
    assertEquals(false, strict.canStepUp("u", "c"));
    assertEquals(true, strict.canStepUp("u"));
    when(emailMfa.allowedFor("c")).thenReturn(true);
    assertEquals(MfaMethod.EMAIL_CODE, strict.methodFor("u", "c", true));
    assertEquals(true, strict.canStepUp("u", "c"));
    when(totp.status("u")).thenReturn(new TotpService.Status(true, false));
    assertEquals(MfaMethod.TOTP, strict.methodFor("u", "c", true));
  }
}
