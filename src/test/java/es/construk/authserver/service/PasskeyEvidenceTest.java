package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.PasskeyProperties;
import es.construk.authserver.data.internal.MfaMethod;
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
    when(policy.preferredMethod("user", "client")).thenReturn(MfaMethod.WEBAUTHN);
    when(credentials.findById("key")).thenReturn(Optional.of(credential));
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
          when(policy.preferredMethod("user", "client")).thenReturn(MfaMethod.NONE);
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
    when(policy.preferredMethod("user", "client")).thenReturn(MfaMethod.valueOf(name));
    method =
        name.equals("EMAIL_CODE")
            ? FactorProviderRegistry.EMAIL_AMR
            : FactorProviderRegistry.CARD_AMR;
    methods = List.of("pwd", "mfa", method);
    fingerprint = name;
    credentialId = null;
    uv = false;
    assertTrue(service.reusable("user", "client", evidence()));
  }

  @Test
  void recoveryEvidenceOnlyFinishesItsOriginalTransaction() {
    when(policy.preferredMethod("user", "client")).thenReturn(MfaMethod.COORDINATE_CARD);
    method = FactorProviderRegistry.RECOVERY_AMR;
    methods = List.of("pwd", "mfa", method);
    fingerprint = "COORDINATE_CARD";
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
      when(policy.preferredMethod("user", "client")).thenReturn(MfaMethod.EMAIL_CODE);
    var ctx = new PasskeyService.Context("user", "op", "browser", "tx", client, evidence());
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> service.beginRecovery(ctx, "code"));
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
}
