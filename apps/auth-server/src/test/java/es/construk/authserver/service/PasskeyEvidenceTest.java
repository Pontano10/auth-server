package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.security.MfaFactor;

import es.construk.authserver.config.PasskeyProperties;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.FactorProviderRegistry;
import es.construk.authserver.web.AuthenticationEvidence;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PasskeyEvidenceTest {
  final UserRepository users = mock(UserRepository.class);
  final PasskeyCredentialRepository credentials = mock(PasskeyCredentialRepository.class);
  final PasskeyChallengeRepository challenges = mock(PasskeyChallengeRepository.class);
  final OpSessionManager sessions = mock(OpSessionManager.class);
  final PasskeyProperties settings = new PasskeyProperties();
  final MfaPolicyService policy = mock(MfaPolicyService.class);
  final PasskeyService service =
      new PasskeyService(
          users,
          credentials,
          challenges,
          sessions,
          settings,
          policy,
          mock(AuthorizationRevocationService.class),
          mock(AuditLogService.class),
          mock(FactorRecoveryService.class),
          mock(es.construk.authserver.service.mail.IdentityMailService.class));
  final User user = new User();
  final PasskeyCredential credential = new PasskeyCredential();
  Instant primary;
  Instant verified;
  String method;
  String fingerprint;
  String credentialId;
  Boolean uv;
  List<String> methods;
  long epoch;

  @BeforeEach
  void setup() {
    settings.setEnabled(true);
    settings.setRpId("id.test");
    settings.setOrigins(Set.of("https://id.test"));
    primary = Instant.now().minusSeconds(10);
    verified = Instant.now().minusSeconds(1);
    method = FactorProviderRegistry.WEBAUTHN_AMR;
    fingerprint = settings.fingerprint();
    credentialId = "key";
    uv = true;
    methods = List.of("pwd", "mfa", method);
    epoch = 0;
    user.setUserId("user");
    user.setUsername("test");
    credential.setUserId("user");
    credential.setRpId("id.test");
    when(users.findById("user")).thenReturn(Optional.of(user));
    when(users.findByUserIdForUpdate("user")).thenReturn(Optional.of(user));
    when(policy.plan("user", "client"))
        .thenReturn(plan(MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.WEBAUTHN_KEY));
    when(policy.passkeyUsable("user", "client")).thenReturn(true);
    when(policy.passkeyAccepted("user", "client")).thenReturn(true);
    when(credentials.findById("key")).thenReturn(Optional.of(credential));
  }

  static MfaPolicyService.Plan plan(MfaFactor... accepted) {
    return new MfaPolicyService.Plan(true, 1, 1, List.of(accepted), List.of(accepted), List.of());
  }

  AuthenticationEvidence evidence() {
    return new AuthenticationEvidence(
        primary,
        methods,
        epoch,
        new FactorProof(method, verified, credentialId, uv, fingerprint, "transaction"));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "absent",
        "no-primary",
        "no-factor",
        "missing-user",
        "disabled-user",
        "epoch",
        "markers",
        "method",
        "null-time",
        "future",
        "old",
        "before-primary",
        "policy",
        "disabled-feature",
        "uv",
        "missing-credential",
        "revoked",
        "owner",
        "rp",
        "sso-disabled",
        "different-method"
      })
  void staleOrUnboundEvidenceNeverSatisfiesSilentAuthentication(String variant) {
    AuthenticationEvidence override = null;
    switch (variant) {
      case "no-primary" -> primary = null;
      case "no-factor" -> override = new AuthenticationEvidence(primary, methods, epoch);
      case "missing-user" -> when(users.findById("user")).thenReturn(Optional.empty());
      case "disabled-user" -> user.setEnabled(false);
      case "epoch" -> epoch = 1;
      case "markers" -> methods = List.of("pwd");
      case "method" -> method = FactorProviderRegistry.CARD_AMR;
      case "null-time" -> verified = null;
      case "future" -> verified = Instant.now().plusSeconds(50);
      case "old" -> verified = Instant.now().minusSeconds(301);
      case "before-primary" -> verified = primary.minusSeconds(1);
      case "policy" -> fingerprint = "old";
      case "disabled-feature" -> settings.setEnabled(false);
      case "uv" -> uv = false;
      case "missing-credential" -> credentialId = null;
      case "revoked" -> credential.setRevokedAt(Instant.now());
      case "owner" -> credential.setUserId("other");
      case "rp" -> credential.setRpId("other.test");
      case "sso-disabled" -> settings.setSsoLifetimeSeconds(0);
      case "different-method" ->
          when(policy.plan("user", "client")).thenReturn(plan(MfaFactor.TOTP));
    }
    assertFalse(
        service.reusable(
            "user",
            "client",
            variant.equals("absent") ? null : override == null ? evidence() : override));
  }

  @Test
  void currentProofAndExplicitlyRelaxedOrdinaryUvPolicyAreHonest() {
    assertTrue(service.reusable("user", "client", evidence()));
    settings.setLoginRequiresUv(false);
    fingerprint = settings.fingerprint();
    uv = false;
    assertTrue(service.reusable("user", "client", evidence()));
  }

  @ParameterizedTest
  @ValueSource(strings = {"EMAIL_CODE", "COORDINATE_CARD"})
  void legacyFactorsAreReusableOnlyUnderTheirCurrentMethodPolicy(String name) {
    when(policy.plan("user", "client")).thenReturn(plan(MfaFactor.valueOf(name)));
    method =
        name.equals("EMAIL_CODE")
            ? FactorProviderRegistry.EMAIL_AMR
            : FactorProviderRegistry.CARD_AMR;
    methods = List.of("pwd", "mfa", method);
    fingerprint = method;
    credentialId = null;
    uv = false;
    assertTrue(service.reusable("user", "client", evidence()));
  }

  @Test
  void aCumulativePolicyNeedsEveryFactorItAsksFor() {
    when(policy.plan("user", "client"))
        .thenReturn(
            new MfaPolicyService.Plan(
                true,
                1,
                2,
                List.of(MfaFactor.TOTP, MfaFactor.WEBAUTHN_PLATFORM, MfaFactor.WEBAUTHN_KEY),
                List.of(MfaFactor.TOTP, MfaFactor.WEBAUTHN_PLATFORM),
                List.of()));
    assertFalse(service.reusable("user", "client", evidence()), "one passkey is one factor");
    methods = List.of("pwd", "mfa", FactorProviderRegistry.TOTP_AMR, method);
    assertFalse(service.reusable("user", "client", evidence()), "old AMR has no TOTP proof");
    assertEquals(List.of(method), service.completedFactors("user", "client", evidence(), "transaction"));
    // The same factor twice is still one.
    methods = List.of("pwd", "mfa", method, method);
    assertFalse(service.reusable("user", "client", evidence()));
  }

  @Test
  void cumulativeProofsWorkInEitherOrderAndRetainThePasskeyKind() {
    when(policy.plan("user", "client"))
        .thenReturn(new MfaPolicyService.Plan(true, 1, 2,
            List.of(MfaFactor.TOTP, MfaFactor.WEBAUTHN_KEY), List.of(), List.of()));
    credential.setTransports("[\"usb\"]");
    var web = evidence().factorProof();
    var totp = new FactorProof(FactorProviderRegistry.TOTP_AMR, verified, null, false,
        FactorProviderRegistry.TOTP_AMR, "transaction");
    for (boolean webFirst : List.of(true, false)) {
      var session = new org.springframework.mock.web.MockHttpSession();
      session.setAttribute(AuthenticationEvidence.class.getName(),
          new AuthenticationEvidence(primary, List.of("pwd"), epoch));
      var first = webFirst ? web : totp;
      var last = webFirst ? totp : web;
      AuthenticationEvidence.secondFactor(session, first.getMethod(), first);
      AuthenticationEvidence.secondFactor(session, last.getMethod(), last);
      var e = AuthenticationEvidence.get(session);
      assertTrue(service.satisfies("user", "client", e, "transaction"));
      assertTrue(service.reusable("user", "client", e));
      assertEquals(2, service.completedFactors("user", "client", e, "transaction").size());
      credential.setTransports("[\"internal\"]");
      assertFalse(service.reusable("user", "client", e), "device passkey is not a physical key");
      assertFalse(service.completedFactors("user", "client", e, "transaction").contains(method));
      credential.setTransports("[\"usb\"]");
      credential.setRevokedAt(Instant.now());
      assertFalse(service.reusable("user", "client", e), "revocation applies even with TOTP last");
      credential.setRevokedAt(null);
    }
  }

  @Test
  void everyProofMustBeFreshAndBoundToTheSignInAndPolicy() {
    when(policy.plan("user", "client"))
        .thenReturn(new MfaPolicyService.Plan(true, 1, 2,
            List.of(MfaFactor.TOTP, MfaFactor.WEBAUTHN_PLATFORM), List.of(), List.of()));
    var totp = new FactorProof(FactorProviderRegistry.TOTP_AMR, verified, null, false,
        FactorProviderRegistry.TOTP_AMR, "transaction");
    for (String defect : List.of("missing", "expired", "future", "before-primary", "policy", "method")) {
      var web = new FactorProof(method,
          switch (defect) {
            case "expired" -> Instant.now().minusSeconds(301);
            case "future" -> Instant.now().plusSeconds(60);
            case "before-primary" -> primary.minusSeconds(1);
            default -> verified;
          }, credentialId, uv, defect.equals("policy") ? "old" : fingerprint, "transaction");
      var proofs = new HashMap<String, FactorProof>();
      proofs.put(totp.getMethod(), totp);
      if (!defect.equals("missing")) proofs.put(defect.equals("method") ? "wrong" : method, web);
      var e = new AuthenticationEvidence(primary,
          List.of("pwd", "mfa", method, totp.getMethod()), epoch, totp, "client", proofs);
      assertFalse(service.satisfies("user", "client", e, "transaction"), defect);
      assertEquals(List.of(totp.getMethod()),
          service.completedFactors("user", "client", e, "transaction"), defect);
    }
  }

  @Test
  void primaryMailCannotBeCountedEvenWithAMailProofInTheSession() {
    when(policy.plan("user", "client")).thenReturn(plan(MfaFactor.EMAIL_CODE));
    method = FactorProviderRegistry.EMAIL_AMR;
    fingerprint = method;
    methods = List.of("otp", "mfa", "otp");
    assertFalse(service.reusable("user", "client", evidence()));
    assertEquals(List.of(), service.completedFactors("user", "client", evidence(), "transaction"));
  }

  @Test
  void onlyTheAcceptedKindOfPasskeyCounts() {
    when(policy.plan("user", "client")).thenReturn(plan(MfaFactor.WEBAUTHN_KEY));
    credential.setTransports("[\"internal\",\"hybrid\"]");
    assertFalse(service.reusable("user", "client", evidence()), "a device passkey is not a key");
    credential.setTransports("[\"usb\",\"nfc\"]");
    assertTrue(service.reusable("user", "client", evidence()));
  }

  @Test
  void aStrongerFloorThanTheProvenFactorAsksAgain() {
    when(policy.plan("user", "client"))
        .thenReturn(
            new MfaPolicyService.Plan(
                true, 3, 1, List.of(MfaFactor.WEBAUTHN_PLATFORM), List.of(), List.of()));
    method = FactorProviderRegistry.TOTP_AMR;
    methods = List.of("pwd", "mfa", method);
    fingerprint = method;
    credentialId = null;
    assertFalse(service.reusable("user", "client", evidence()));
  }

  @Test
  void recoveryEvidenceOnlyFinishesItsOriginalTransaction() {
    when(policy.plan("user", "client")).thenReturn(plan(MfaFactor.COORDINATE_CARD));
    method = FactorProviderRegistry.RECOVERY_AMR;
    methods = List.of("pwd", "mfa", method);
    fingerprint = method;
    assertFalse(service.reusable("user", "client", evidence()));
    assertFalse(service.satisfies("user", "client", evidence(), "other"));
    assertTrue(service.satisfies("user", "client", evidence(), "transaction"));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "null",
        "user",
        "op",
        "browser",
        "transaction",
        "missing-user",
        "disabled",
        "no-evidence",
        "epoch",
        "password",
        "time",
        "future"
      })
  void malformedActorsFailClosedBeforeCeremonyCreation(String variant) {
    String uid = "user", op = "op", browser = "browser", tx = "management";
    AuthenticationEvidence e = evidence();
    switch (variant) {
      case "user" -> uid = null;
      case "op" -> op = null;
      case "browser" -> browser = null;
      case "transaction" -> tx = null;
      case "missing-user" -> when(users.findByUserIdForUpdate("user")).thenReturn(Optional.empty());
      case "disabled" -> user.setEnabled(false);
      case "no-evidence" -> e = null;
      case "epoch" -> e = new AuthenticationEvidence(primary, methods, 1);
      case "password" -> e = new AuthenticationEvidence(primary, List.of("mfa"), 0);
      case "time" -> e = new AuthenticationEvidence(null, methods, 0);
      case "future" -> e = new AuthenticationEvidence(Instant.now().plusSeconds(30), methods, 0);
    }
    var ctx = new PasskeyService.Context(uid, op, browser, tx, null, e);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginRegistration(variant.equals("null") ? null : ctx, "Key", false));
    verifyNoInteractions(challenges);
  }

  @Test
  void publicKeyBytesCannotMutateTheStoredSnapshot() {
    var c = new PasskeyCredential();
    assertNull(c.getPublicKeyData());
    byte[] bytes = {1, 2};
    c.setPublicKeyData(bytes);
    bytes[0] = 3;
    byte[] exposed = c.getPublicKeyData();
    exposed[0] = 4;
    assertEquals(1, c.getPublicKeyData()[0]);
    c.setPublicKeyData(null);
    assertNull(c.getPublicKeyData());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "missing",
        "no-time",
        "old",
        "future",
        "no-marker",
        "unknown",
        "backup",
        "wrong-method",
        "no-uv",
        "policy",
        "missing-key",
        "foreign-key",
        "revoked-key"
      })
  void nativeKeyManagementRejectsStaleWeakOrUnownedEvidence(String variant) {
    user.setRequireMfa(true);
    user.setMfaMethod("WEBAUTHN");
    AuthenticationEvidence e;
    switch (variant) {
      case "no-time" -> verified = null;
      case "old" -> verified = Instant.now().minusSeconds(301);
      case "future" -> verified = Instant.now().plusSeconds(20);
      case "no-marker" -> methods = List.of("pwd", method);
      case "unknown" -> method = "unsupported";
      case "backup" -> method = FactorProviderRegistry.RECOVERY_AMR;
      case "wrong-method" -> method = FactorProviderRegistry.CARD_AMR;
      case "no-uv" -> uv = false;
      case "policy" -> fingerprint = "stale";
      case "missing-key" -> credentialId = null;
      case "foreign-key" -> credential.setUserId("someone-else");
      case "revoked-key" -> credential.setRevokedAt(Instant.now());
    }
    e = variant.equals("missing") ? new AuthenticationEvidence(primary, methods, 0) : evidence();
    var ctx = new PasskeyService.Context("user", "op", "browser", "management", null, e);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginRegistration(ctx, "Replacement", true));
    verifyNoInteractions(challenges);
  }

  @Test
  void recoveryCannotAuthenticateListOrRemoveExistingKeys() {
    var ctx = new PasskeyService.Context("user", "op", "browser", "tx", "client", evidence(), true);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class, () -> service.list(ctx));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.remove(ctx, "key"));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginAuthentication(ctx));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.finishAuthentication(ctx, "ceremony", "{}"));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginRecovery(ctx, "code"));
    verifyNoInteractions(challenges);
  }

  @ParameterizedTest
  @ValueSource(strings = {"management", "old-password", "legacy-policy"})
  void recoveryNeedsRecentPasswordAndNativeClientPolicy(String variant) {
    String client = variant.equals("management") ? null : "client";
    if (variant.equals("old-password")) primary = Instant.now().minusSeconds(301);
    if (variant.equals("legacy-policy"))
      when(policy.passkeyAccepted("user", "client")).thenReturn(false);
    var ctx = new PasskeyService.Context("user", "op", "browser", "tx", client, evidence());
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginRecovery(ctx, "code"));
  }

  @Test
  void aPasskeySignInCountsOnlyWithAKindTheClientAccepts() {
    credential.setId(credentialId);
    credential.setTransports("[\"internal\"]");
    when(credentials.findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt("user", "id.test"))
        .thenReturn(List.of(credential));
    when(policy.acceptsPasskey("user", "client", "[\"internal\"]")).thenReturn(true);
    assertTrue(service.signInAccepted("user", "client", evidence()));
    when(policy.acceptsPasskey("user", "client", "[\"internal\"]")).thenReturn(false);
    assertFalse(service.signInAccepted("user", "client", evidence()), "only security keys");
    assertFalse(service.signInAccepted("user", "client", null));
  }

  @Test
  void optionEnvelopeCopiesTheCallerMapAndCannotBeMutated() {
    var mutable = new HashMap<String, Object>();
    mutable.put("challenge", "value");
    var options = new PasskeyService.Options("ceremony", Instant.now(), mutable);
    mutable.clear();
    assertEquals("value", options.publicKey().get("challenge"));
    assertThrows(
        UnsupportedOperationException.class, () -> options.publicKey().put("challenge", "altered"));
  }

  @Test
  void aPasskeySignInIsAcceptedOnlyForARegisteredKindTheClientTakes() {
    credential.setId("key");
    credential.setTransports("[\"usb\"]");
    when(credentials.findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt("user", "id.test"))
        .thenReturn(List.of(credential));
    when(policy.acceptsPasskey("user", "client", "[\"usb\"]")).thenReturn(true);
    assertFalse(service.signInAccepted("user", "client", null));
    var totp = new FactorProof(FactorProviderRegistry.TOTP_AMR, verified, null, false,
        FactorProviderRegistry.TOTP_AMR, "transaction");
    assertFalse(
        service.signInAccepted(
            "user", "client", new AuthenticationEvidence(primary, methods, epoch, totp)),
        "no passkey proof in the sign-in");
    assertTrue(service.signInAccepted("user", "client", evidence()));
    when(policy.acceptsPasskey("user", "client", "[\"usb\"]")).thenReturn(false);
    assertFalse(service.signInAccepted("user", "client", evidence()), "kind not taken");
    credentialId = "other";
    assertFalse(service.signInAccepted("user", "client", evidence()), "not a registered passkey");
    when(users.findById("user")).thenReturn(Optional.empty());
    assertFalse(service.signInAccepted("user", "client", evidence()), "account gone");
  }

  @Test
  void aPasskeyOnlyAcceptedAsAFurtherFactorIsOfferedAgainWithoutTheFloor() {
    credential.setTransports("[\"usb\"]");
    // The person's floor takes only TOTP; a key alone counts as nothing yet.
    when(policy.plan("user", "client"))
        .thenReturn(new MfaPolicyService.Plan(true, 1, 1,
            List.of(MfaFactor.TOTP), List.of(MfaFactor.TOTP), List.of(),
            List.of(MfaFactor.TOTP, MfaFactor.WEBAUTHN_KEY), List.of()));
    assertFalse(service.satisfies("user", "client", evidence(), "transaction"));
    assertEquals(List.of(), service.completedFactors("user", "client", evidence(), "transaction"));
  }

  @Test
  void aFactorTheClientDoesNotTakeIsNeverCompleted() {
    when(policy.plan("user", "client")).thenReturn(plan(MfaFactor.WEBAUTHN_PLATFORM));
    method = FactorProviderRegistry.TOTP_AMR;
    methods = List.of("pwd", "mfa", method);
    fingerprint = method;
    credentialId = null;
    uv = false;
    assertEquals(List.of(), service.completedFactors("user", "client", evidence(), "transaction"));
    assertFalse(service.satisfies("user", "client", evidence(), "transaction"));
  }

  @Test
  void evidenceWithoutAFirstFactorOrANamedProofProvesNothing() {
    methods = List.of("mfa", method);
    assertFalse(service.satisfies("user", "client", evidence(), "transaction"), "no first factor");
    methods = List.of("pwd", "mfa", method);
    var unnamed =
        new AuthenticationEvidence(
            primary, methods, epoch, new FactorProof(null, verified, "key", true, fingerprint));
    assertTrue(unnamed.factorProofs().isEmpty());
    assertFalse(service.satisfies("user", "client", unnamed, "transaction"), "proof without method");
    assertEquals(List.of(), service.completedFactors("user", "client", unnamed, null));
  }

  @Test
  void aProofFromAnEarlierTransactionLivesForTheSingleSignOnLifetime() {
    settings.setSsoLifetimeSeconds(600);
    fingerprint = settings.fingerprint();
    primary = Instant.now().minusSeconds(500);
    verified = Instant.now().minusSeconds(400);
    assertTrue(service.reusable("user", "client", evidence()), "within the SSO lifetime");
    assertFalse(
        service.satisfies("user", "client", evidence(), "transaction"),
        "the current transaction only trusts a proof of the last five minutes");
    verified = Instant.now().minusSeconds(601);
    assertFalse(service.reusable("user", "client", evidence()), "beyond the SSO lifetime");
  }

  @Test
  void aClientSignInWithoutAFirstFactorCannotManagePasskeys() {
    var noFirst = new AuthenticationEvidence(primary, List.of("mfa", method), epoch);
    var ctx = new PasskeyService.Context("user", "op", "browser", "tx", "client", noFirst, false);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginRegistration(ctx, "Key", false));
    var mailed =
        new AuthenticationEvidence(primary, List.of(AuthenticationEvidence.EMAIL_CODE), epoch);
    var recovery = new PasskeyService.Context("user", "op", "browser", "tx", "client", mailed, true);
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginRegistration(recovery, "Key", false),
        "a limited recovery still needs the password");
    verifyNoInteractions(challenges);
  }
}
