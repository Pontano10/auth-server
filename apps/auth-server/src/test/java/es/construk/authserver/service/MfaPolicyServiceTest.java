package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.PasskeyCredential;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.PasskeyCredentialRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.FactorProviderRegistry;
import es.construk.authserver.security.MfaFactor;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The unified second-factor policy: which methods, how strong, how many, for whom. */
class MfaPolicyServiceTest {
  private final UserRepository users = mock(UserRepository.class);
  private final ClientRepository clients = mock(ClientRepository.class);
  private final TotpService totp = mock(TotpService.class);
  private final es.construk.authserver.security.SecurityPolicyService policies =
      mock(es.construk.authserver.security.SecurityPolicyService.class, RETURNS_DEEP_STUBS);
  private final PasskeyCredentialRepository passkeys = mock(PasskeyCredentialRepository.class);
  private final MfaScopePolicyService scopes = mock(MfaScopePolicyService.class);
  private final CoordinateCardService cards = mock(CoordinateCardService.class);
  private final MfaPolicyService service =
      new MfaPolicyService(users, clients, totp, policies, null, passkeys, scopes, cards);

  private final User user = new User();
  private final Client client = new Client("c");

  @BeforeEach
  void setup() {
    user.setUserId("u");
    user.setEmail("u@test.local");
    when(users.getReferenceById("u")).thenReturn(user);
    when(clients.getReferenceById("c")).thenReturn(client);
    when(totp.status("u")).thenReturn(new TotpService.Status(false, false));
    when(passkeys.findByUserIdAndRevokedAtIsNull("u")).thenReturn(List.of());
    scope(false, 1, 1, Map.of());
    when(scopes.forUserRoles("u")).thenReturn(MfaScopePolicyService.RoleDemand.NONE);
  }

  /** Resolved scope policy: every available method on unless {@code off} says otherwise. */
  private void scope(boolean require, int level, int factors, Map<MfaFactor, Boolean> off) {
    Map<String, Boolean> methods = new LinkedHashMap<>();
    for (MfaFactor f : MfaFactor.values())
      methods.put(f.name(), f.available() && off.getOrDefault(f, true));
    when(scopes.forClient("c"))
        .thenReturn(
            new MfaScopePolicyService.Resolved(
                require, "CLIENT", level, "CLIENT", factors, "CLIENT", methods, Map.of(), List.of()));
  }

  private void withTotp() {
    when(totp.status("u")).thenReturn(new TotpService.Status(true, false));
  }

  private void withPasskey(String transports) {
    var c = new PasskeyCredential();
    c.setTransports(transports);
    when(passkeys.findByUserIdAndRevokedAtIsNull("u")).thenReturn(List.of(c));
  }

  @Test
  void withoutAnyRequirementNoFactorIsAsked() {
    assertFalse(service.isMfaRequired("u", "c"));
    assertEquals(MfaMethod.NONE, service.methodFor("u", "c", false));
  }

  @Test
  void theBestMethodTheAccountHasComesFirstAndThePersonMayPickAnother() {
    scope(true, 1, 1, Map.of());
    withTotp();
    withPasskey("[\"internal\"]");
    var plan = service.plan("u", "c");
    assertEquals(
        List.of(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.TOTP, MfaFactor.EMAIL_CODE), plan.usable());
    assertEquals(MfaMethod.WEBAUTHN, service.preferredMethod("u", "c"));
    assertEquals(MfaMethod.TOTP, service.methodFor("u", "c", false, false, "TOTP", List.of()));
    // A pick outside the accepted methods is ignored.
    assertEquals(
        MfaMethod.WEBAUTHN, service.methodFor("u", "c", false, false, "SMS_CODE", List.of()));
  }

  @Test
  void theMinimumLevelLeavesOutWeakerMethods() {
    scope(true, 2, 1, Map.of());
    withTotp();
    var plan = service.plan("u", "c");
    assertFalse(plan.allows(MfaFactor.EMAIL_CODE));
    assertFalse(plan.allows(MfaFactor.COORDINATE_CARD));
    assertEquals(MfaMethod.TOTP, service.preferredMethod("u", "c"));
    scope(true, 3, 1, Map.of());
    assertThrows(
        MfaPolicyService.StrongFactorRequiredException.class, () -> service.preferredMethod("u", "c"));
    assertTrue(service.strongFactorMissing("u", "c", false, false));
  }

  @Test
  void aMethodSwitchedOffIsNeverOffered() {
    scope(true, 1, 1, Map.of(MfaFactor.EMAIL_CODE, false));
    assertThrows(
        MfaPolicyService.StrongFactorRequiredException.class, () -> service.preferredMethod("u", "c"));
    assertFalse(service.emailFactorAllowed("c"));
    withTotp();
    assertEquals(MfaMethod.TOTP, service.preferredMethod("u", "c"));
  }

  @Test
  void cumulativeFactorsAskTheNextMethodNotYetProven() {
    scope(true, 1, 2, Map.of());
    withTotp();
    assertEquals(MfaMethod.TOTP, service.methodFor("u", "c", false, false, null, List.of()));
    assertEquals(
        MfaMethod.EMAIL_CODE,
        service.methodFor("u", "c", false, false, null, List.of(FactorProviderRegistry.TOTP_AMR)));
    // Nothing left to ask: the account cannot meet the policy.
    assertThrows(
        MfaPolicyService.StrongFactorRequiredException.class,
        () ->
            service.methodFor(
                "u",
                "c",
                false,
                false,
                null,
                List.of(FactorProviderRegistry.TOTP_AMR, FactorProviderRegistry.EMAIL_AMR)));
  }

  @Test
  void rolesOnlyTighten() {
    withTotp();
    when(scopes.forUserRoles("u"))
        .thenReturn(new MfaScopePolicyService.RoleDemand(true, 2, 1, List.of("superadmin")));
    var plan = service.plan("u", "c");
    assertTrue(plan.required(), "the role asks for MFA where the client does not");
    assertEquals(2, plan.minLevel());
    assertEquals(List.of(MfaFactor.TOTP), plan.usable());
    assertEquals(List.of("superadmin"), plan.roles());
  }

  @Test
  void thePersonsOwnStrongMethodOnlyRaisesTheLevelAndNeverTurnsAMethodBackOn() {
    user.setRequireMfa(true);
    user.setMfaMethod("TOTP");
    withTotp();
    // The scope takes TOTP and the mailed code: the person's app is their floor.
    scope(true, 1, 1, Map.of());
    assertFalse(service.plan("u", "c").allows(MfaFactor.EMAIL_CODE));
    assertEquals(MfaMethod.TOTP, service.preferredMethod("u", "c"));
    // The client only takes the card: the person's app does not count there.
    scope(
        true,
        1,
        1,
        Map.of(
            MfaFactor.TOTP, false,
            MfaFactor.EMAIL_CODE, false,
            MfaFactor.WEBAUTHN_KEY, false,
            MfaFactor.WEBAUTHN_PLATFORM, false));
    assertFalse(service.plan("u", "c").allows(MfaFactor.TOTP));
    assertEquals(List.of(MfaFactor.COORDINATE_CARD), service.plan("u", "c").allowed());
  }

  @Test
  void theStrongClassPassesOverTheMailedCode() {
    user.setEmail("u@test.local");
    scope(true, 1, 1, Map.of());
    when(cards.hasActiveCard("u")).thenReturn(true);
    assertEquals(MfaMethod.COORDINATE_CARD, service.methodFor("u", "c", false, true));
    when(cards.hasActiveCard("u")).thenReturn(false);
    assertEquals(MfaMethod.EMAIL_CODE, service.methodFor("u", "c", false, true), "acr tells the truth");
  }

  @Test
  void primaryMailIsNeverASecondFactorOrAPersonalFloor() {
    scope(true, 1, 1, Map.of());
    assertFalse(service.emailSignInAllowed("u", "c"));
    assertFalse(service.canStepUp("u", "c", true));
    withTotp();
    assertTrue(service.emailSignInAllowed("u", "c"));
    assertEquals(MfaMethod.TOTP,
        service.methodFor("u", "c", false, false, "EMAIL_CODE", List.of(), true));
    assertFalse(service.pending(service.plan("u", "c"), List.of(), true)
        .contains(MfaFactor.EMAIL_CODE));
    scope(true, 1, 2, Map.of());
    assertFalse(service.emailSignInAllowed("u", "c"), "mail cannot complete two factors with TOTP");
    withPasskey("[\"usb\"]");
    assertTrue(service.emailSignInAllowed("u", "c"));
    // An e-mail-only personal floor must still be met by an actual second factor.
    scope(true, 1, 1, Map.of(MfaFactor.TOTP, false,
        MfaFactor.WEBAUTHN_KEY, false, MfaFactor.WEBAUTHN_PLATFORM, false));
    assertFalse(service.emailSignInAllowed("u", "c"));
    scope(false, 1, 1, Map.of());
    assertTrue(service.emailSignInAllowed("u", "c"));
  }

  @Test
  void aMailOnlyRiskStepUpIsSkippedAfterMailSignIn() {
    assertTrue(service.canStepUp("u", "c", false));
    assertFalse(service.canStepUp("u", "c", true));
    assertEquals(MfaMethod.NONE,
        service.methodFor("u", "c", true, false, "EMAIL_CODE", List.of(), true));
  }

  @Test
  void aRiskStepUpNeverBlocks() {
    scope(false, 1, 1, Map.of(MfaFactor.EMAIL_CODE, false));
    assertEquals(MfaMethod.NONE, service.methodFor("u", "c", true));
    assertFalse(service.canStepUp("u", "c"));
    assertTrue(service.canStepUp("u"));
    withTotp();
    assertEquals(MfaMethod.TOTP, service.methodFor("u", "c", true));
    assertTrue(service.canStepUp("u", "c"));
  }

  @Test
  void passkeysAreTwoKindsWithOneChallenge() {
    scope(true, 1, 1, Map.of(MfaFactor.WEBAUTHN_PLATFORM, false, MfaFactor.EMAIL_CODE, false));
    withPasskey("[\"usb\"]");
    assertTrue(service.passkeyUsable("u", "c"));
    assertTrue(service.acceptsPasskey("u", "c", "[\"usb\",\"nfc\"]"));
    assertFalse(service.acceptsPasskey("u", "c", "[\"internal\"]"));
    assertFalse(service.acceptsPasskey("u", "c", "[]"), "unknown counts as the device kind");
    assertEquals(1, service.plan("u", "c").usableChallenges());
  }

  @Test
  void satisfiedCountsDistinctAcceptedFactors() {
    var plan =
        new MfaPolicyService.Plan(
            true,
            2,
            2,
            List.of(MfaFactor.TOTP, MfaFactor.WEBAUTHN_KEY),
            List.of(),
            List.of());
    String totpAmr = FactorProviderRegistry.TOTP_AMR;
    String key = FactorProviderRegistry.WEBAUTHN_AMR;
    assertEquals(1, MfaPolicyService.satisfied(plan, List.of(totpAmr, "otp"), null, false));
    assertEquals(1, MfaPolicyService.satisfied(plan, List.of(totpAmr, key), null, false));
    assertEquals(
        2, MfaPolicyService.satisfied(plan, List.of(totpAmr, key), MfaFactor.WEBAUTHN_KEY, false));
    assertEquals(
        1,
        MfaPolicyService.satisfied(
            plan, List.of(totpAmr, key), MfaFactor.WEBAUTHN_PLATFORM, false));
    String recovery = FactorProviderRegistry.RECOVERY_AMR;
    // A recovery code never adds a factor to a cumulative sign-in.
    assertEquals(1, MfaPolicyService.satisfied(plan, List.of(totpAmr, recovery), null, true));
    var single =
        new MfaPolicyService.Plan(
            true, 1, 1, List.of(MfaFactor.TOTP, MfaFactor.WEBAUTHN_KEY), List.of(), List.of());
    assertEquals(1, MfaPolicyService.satisfied(single, List.of(recovery), null, true));
    assertEquals(0, MfaPolicyService.satisfied(single, List.of(recovery), null, false));
    // Where only passkeys count, a recovery code does not replace one (MFA-02).
    var passkeysOnly =
        new MfaPolicyService.Plan(
            true, 1, 1, List.of(MfaFactor.WEBAUTHN_KEY, MfaFactor.WEBAUTHN_PLATFORM), List.of(), List.of());
    assertEquals(0, MfaPolicyService.satisfied(passkeysOnly, List.of(recovery), null, true));
    assertFalse(MfaPolicyService.recoveryAccepted(passkeysOnly));
    assertTrue(MfaPolicyService.recoveryAccepted(single));
    var high = new MfaPolicyService.Plan(true, 3, 1, List.of(MfaFactor.WEBAUTHN_KEY), List.of(), List.of());
    assertEquals(0, MfaPolicyService.satisfied(high, List.of(recovery), null, true));
  }

  @Test
  void withoutScopePolicyTheOldPerClientMethodStillRestricts() {
    var legacy = new MfaPolicyService(users, clients, totp, policies);
    client.setRequireMfa(true);
    client.setMfaMethod("COORDINATE_CARD");
    user.setMfaMethod("COORDINATE_CARD");
    withTotp();
    assertTrue(legacy.isMfaRequired("u", "c"));
    assertEquals(MfaMethod.COORDINATE_CARD, legacy.preferredMethod("u", "c"));
    client.setMfaMethod(null);
    assertEquals(MfaMethod.TOTP, legacy.preferredMethod("u", "c"));
    assertEquals("u@test.local", legacy.getEmail("u"));
  }

  @Test
  void withoutAClientAStepUpNeedsAFactorOtherThanTheMailThatSignedIn() {
    assertTrue(service.canStepUp("u", null, false), "the mailed code is a factor after a password");
    assertFalse(service.canStepUp("u", null, true), "but not again after a mailed sign-in");
    withTotp();
    assertTrue(service.canStepUp("u", null, true));
  }

  @Test
  void aPlanIsSatisfiableOnlyWithEnoughDistinctMethodsSetUp() {
    var none = List.<MfaFactor>of();
    var totp = List.of(MfaFactor.TOTP);
    assertTrue(MfaPolicyService.satisfiable(new MfaPolicyService.Plan(false, 1, 1, totp, none, List.of())));
    assertFalse(MfaPolicyService.satisfiable(new MfaPolicyService.Plan(true, 2, 1, totp, none, List.of())));
    assertTrue(MfaPolicyService.satisfiable(new MfaPolicyService.Plan(true, 2, 1, totp, totp, List.of())));
    // Both kinds of passkey are one method: they never make two factors.
    var passkeys = List.of(MfaFactor.WEBAUTHN_KEY, MfaFactor.WEBAUTHN_PLATFORM);
    assertFalse(
        MfaPolicyService.satisfiable(new MfaPolicyService.Plan(true, 3, 2, passkeys, passkeys, List.of())));
    var mixed = List.of(MfaFactor.WEBAUTHN_KEY, MfaFactor.TOTP);
    assertTrue(MfaPolicyService.satisfiable(new MfaPolicyService.Plan(true, 2, 2, mixed, mixed, List.of())));
  }
}
