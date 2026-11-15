package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.exception.*;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.*;
import org.springframework.security.crypto.password.PasswordEncoder;

class AccountSecurityCoverageTest {
  final UserAppStateRepository states = mock(UserAppStateRepository.class);
  final PasswordHistoryService history = mock(PasswordHistoryService.class);
  final SecurityPolicyService policies = mock(SecurityPolicyService.class);
  final AuthLoginEventService events = mock(AuthLoginEventService.class);
  final IdentityMailService mail = mock(IdentityMailService.class);
  final ClientRepository clients = mock(ClientRepository.class);
  final UserRepository users = mock(UserRepository.class);
  final AccountSecurityService service =
      new AccountSecurityService(states, history, policies, events, mail, clients, users);
  final AtomicReference<UserAppState> state = new AtomicReference<>();
  final User user = new User();

  @BeforeEach
  void setup() {
    App app = new App();
    app.setId(1L);
    Client client = new Client("client");
    client.setApp(app);
    user.setUserId("user");
    user.setUsername("alice");
    when(clients.findById("client")).thenReturn(Optional.of(client));
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    when(users.findById("user")).thenReturn(Optional.of(user));
    when(policies.forClient(anyString()))
        .thenReturn(new SecurityPolicy(2, 2, 5, 30, 15, 15, "security@example.test"));
    when(policies.guardrails()).thenReturn(PolicyGuardrails.DEFAULTS);
    when(users.save(any())).thenAnswer(i -> i.getArgument(0));
    when(states.findById(any())).thenAnswer(i -> Optional.ofNullable(state.get()));
    when(states.save(any()))
        .thenAnswer(
            i -> {
              state.set(i.getArgument(0));
              return i.getArgument(0);
            });
  }

  @Test
  void passwordFailuresAreAuditedWithoutChangingAccountState() {
    assertTrue(service.isPwdAllowed("user", "client"));
    for (int i = 0; i < 5; i++) service.onPwdFailure("alice", "client", "127.0.0.1", "test");
    assertTrue(service.isPwdAllowed("user", "client"));
    assertNull(state.get());
    assertEquals(0, user.getGlobalPwdAttempts());
    assertNull(user.getGlobalLockPwdUntil());
    verify(states, never()).save(any());
    verify(users, never()).findByUserIdForUpdate(any());
    verify(mail, never()).locked(any(), any(), any(), any());
    verify(events, times(5))
        .logEvent("user", "client", "PASSWORD", false, "BAD_PASSWORD", "127.0.0.1", "test");
  }

  @Test
  void passwordSuccessClearsExpiredLocalAndGlobalLocks() {
    var activeUntil = Instant.now().plusSeconds(300);
    var previous = UserAppState.builder()
        .id(new UserAppKey("user", 1L))
        .pwdAttempts(2)
        .lockPwdUntil(Instant.EPOCH)
        .build();
    state.set(previous);
    user.setGlobalPwdAttempts(3);
    user.setGlobalLockPwdUntil(activeUntil);
    assertFalse(service.isPwdAllowed("user", "client"));
    assertTrue(service.isMfaAllowed("user", "client"));
    user.setGlobalLockPwdUntil(Instant.EPOCH);
    assertTrue(service.isPwdAllowed("user", "client"));
    service.onPwdSuccess("user", "client", null, null);
    assertEquals(0, state.get().getPwdAttempts());
    assertNull(state.get().getLockPwdUntil());
    assertEquals(0, user.getGlobalPwdAttempts());
    assertNull(user.getGlobalLockPwdUntil());
  }

  @Test
  void authenticatedMfaFailuresUseGlobalCounterAndSuccessResetsIt() {
    when(policies.forClient(anyString()))
        .thenReturn(new SecurityPolicy(10, 10, 5, 30, 15, 15, "security@example.test"));
    when(policies.guardrails()).thenReturn(new PolicyGuardrails(1, 3, 0, 10080, 0, false));

    for (int i = 0; i < 3; i++) service.onMfaFailure("user", "client", null, null);
    assertEquals(3, user.getGlobalMfaAttempts());
    assertFalse(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertEquals(3, user.getGlobalMfaAttempts(), "failures during a global lock are not counted");
    user.setGlobalLockMfaUntil(Instant.EPOCH);
    assertTrue(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertEquals(1, user.getGlobalMfaAttempts());
    service.onMfaSuccess("user", "client", null, null);
    assertEquals(0, user.getGlobalMfaAttempts());
    assertNull(user.getGlobalLockMfaUntil());
  }

  @Test
  void unauthenticatedMfaFailuresAreAuditedWithoutLockingTheAccount() {
    service.onUnauthenticatedMfaFailure("user", "client", "127.0.0.1", "test");

    assertTrue(service.isMfaAllowed("user", "client"));
    assertNull(state.get());
    assertEquals(0, user.getGlobalMfaAttempts());
    assertNull(user.getGlobalLockMfaUntil());
    verify(mail, never()).locked(any(), any(), any(), any());
    verify(events)
        .logEvent("user", "client", "MFA", false, "MFA_CODE_MISMATCH", "127.0.0.1", "test");
  }

  @Test
  void mfaFailuresLockAndExpiredLocksStartANewAttemptWindow() throws Exception {
    assertTrue(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertTrue(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertFalse(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertEquals(2, state.get().getMfaAttempts());
    state.get().setLockMfaUntil(Instant.EPOCH);
    assertTrue(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertEquals(1, state.get().getMfaAttempts());
    service.onMfaSuccess("user", "client", null, null);
    assertEquals(0, state.get().getMfaAttempts());
    assertNotNull(state.get().getLastSuccessAt());
    state.set(null);
    service.onMfaSuccess("user", "client", null, null);
    assertNotNull(state.get().getLastSuccessAt());
  }

  @Test
  void distributedGuessingBlocksOnlyNetworksTheAccountHasNeverUsed() {
    // Policy: 5 failed passwords and a 15 minute window; the account-wide threshold is 15.
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(5, 5, 5, 180, 15, 15, null));
    when(events.passwordFailuresSince(eq("user"), any())).thenReturn(14L);
    assertFalse(service.isPwdGuessingBlocked("user", "client", "203.0.113.9"));
    verify(events, never()).knownNetwork(any(), any());

    when(events.passwordFailuresSince(eq("user"), any())).thenReturn(15L);
    assertTrue(service.isPwdGuessingBlocked("user", "client", "203.0.113.9"));
    when(events.knownNetwork("user", "198.51.100.7")).thenReturn(true);
    assertFalse(service.isPwdGuessingBlocked("user", "client", "198.51.100.7"));

    // The multiple is configurable: 2 lowers the threshold to 10 and 0 switches the guard off.
    org.springframework.test.util.ReflectionTestUtils.setField(service, "accountWideFactor", 2);
    when(events.passwordFailuresSince(eq("user"), any())).thenReturn(9L);
    assertFalse(service.isPwdGuessingBlocked("user", "client", "203.0.113.9"));
    when(events.passwordFailuresSince(eq("user"), any())).thenReturn(10L);
    assertTrue(service.isPwdGuessingBlocked("user", "client", "203.0.113.9"));
    for (int disabled : new int[] {0, -1}) {
      org.springframework.test.util.ReflectionTestUtils.setField(
          service, "accountWideFactor", disabled);
      assertFalse(service.isPwdGuessingBlocked("user", "client", "203.0.113.9"));
    }
    org.springframework.test.util.ReflectionTestUtils.setField(service, "accountWideFactor", 3);
    when(events.passwordFailuresSince(eq("user"), any())).thenReturn(15L);

    // With the lock disabled by policy there is no account-wide guard either.
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(5, 5, 5, 180, 0, 15, null));
    assertFalse(service.isPwdGuessingBlocked("user", "client", "203.0.113.9"));
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(0, 5, 5, 180, 15, 15, null));
    assertFalse(service.isPwdGuessingBlocked("user", "client", "203.0.113.9"));
  }

  @Test
  void unknownClientsAndUsersCannotCreateSecurityState() {
    assertFalse(service.isPwdAllowed("user", "missing"));
    assertFalse(service.isMfaAllowed("user", "missing"));
    service.onPwdFailure("alice", "missing", null, null);
    service.onPwdFailure("missing", "client", null, null);
    service.onPwdSuccess("user", "missing", null, null);
    service.onMfaFailure("user", "missing", null, null);
    service.onMfaSuccess("user", "missing", null, null);
    verify(states, never()).save(any());
  }

  @Test
  void authenticatedMfaLockSurvivesMissingContactAndMailFailure() {
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(1, 1, 0, 0, 5, 5, null));
    service.onMfaFailure("user", "client", null, null);
    assertNotNull(state.get().getLockMfaUntil());
    verify(mail).locked(eq("client"), eq("user"), eq("MFA"), any());
  }

  @Test
  void ageAndHistoryPoliciesRejectExpiredTemporaryAndReusedPasswords() {
    service.enforcePasswordAgeOrThrow("missing", "client");
    service.enforcePasswordAgeOrThrow("user", "client");
    user.setPasswordChangedAt(Instant.now());
    service.enforcePasswordAgeOrThrow("user", "client");
    user.setPasswordChangedAt(Instant.now().minusSeconds(31L * 86400));
    assertThrows(
        PasswordExpiredException.class, () -> service.enforcePasswordAgeOrThrow("user", "client"));
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(1, 1, 0, 0, 5, 5, null));
    // History is global whatever the client: it belongs to the single password of the user.
    when(policies.globalDefaults()).thenReturn(new SecurityPolicy(1, 1, 0, 0, 5, 5, null));
    service.enforcePasswordAgeOrThrow("user", "client");
    user.setPasswordChangedAt(Instant.EPOCH);
    assertThrows(
        PasswordExpiredException.class, () -> service.enforcePasswordAgeOrThrow("user", "client"));
    PasswordEncoder encoder = mock(PasswordEncoder.class);
    PasswordHistory entry = new PasswordHistory();
    entry.setPasswordHash("hash");
    when(history.recent("user", 0)).thenReturn(List.of(entry));
    service.validateNewPasswordAgainstHistory("user", "client", "new", encoder);
    when(encoder.matches("old", "hash")).thenReturn(true);
    assertThrows(
        PasswordReuseNotAllowedException.class,
        () -> service.validateNewPasswordAgainstHistory("user", "client", "old", encoder));
    assertTrue(TemporaryPasswordSupport.isTemporary(TemporaryPasswordSupport.changedAtFor(true)));
    assertFalse(TemporaryPasswordSupport.isTemporary(TemporaryPasswordSupport.changedAtFor(false)));
    assertFalse(TemporaryPasswordSupport.isTemporary(null));
  }
}
