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
}
