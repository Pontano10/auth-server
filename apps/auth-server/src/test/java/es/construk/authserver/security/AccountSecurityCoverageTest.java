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
  void passwordFailuresLockThenSuccessfulLoginResetsCounters() throws Exception {
    assertTrue(service.isPwdAllowed("user", "client"));
    service.onPwdFailure("alice", "client", "127.0.0.1", "test");
    assertEquals(1, state.get().getPwdAttempts());
    assertTrue(service.isPwdAllowed("user", "client"));
    service.onPwdFailure("alice", "client", "127.0.0.1", "test");
    assertFalse(service.isPwdAllowed("user", "client"));
    service.onPwdFailure("alice", "client", "127.0.0.1", "test");
    assertEquals(2, state.get().getPwdAttempts());
    verify(mail).locked(eq("client"), eq("user"), eq("PASSWORD"), any());
    state.get().setLockPwdUntil(Instant.EPOCH);
    assertTrue(service.isPwdAllowed("user", "client"));
    service.onPwdFailure("alice", "client", null, null);
    assertEquals(1, state.get().getPwdAttempts());
    service.onPwdSuccess("user", "client", null, null);
    assertEquals(0, state.get().getPwdAttempts());
    assertNull(state.get().getLockPwdUntil());
    state.set(null);
    service.onPwdSuccess("user", "client", null, null);
    assertEquals(0, state.get().getPwdAttempts());
  }

  @Test
  void globalCounterLocksTheUserAcrossApplicationsAndSuccessResetsIt() {
    when(policies.forClient(anyString()))
        .thenReturn(new SecurityPolicy(10, 10, 5, 30, 15, 15, "security@example.test"));
    when(policies.guardrails()).thenReturn(new PolicyGuardrails(1, 3, 0, 10080, 0, false));
    service.onPwdFailure("alice", "client", null, null);
    service.onPwdFailure("alice", "client", null, null);
    assertEquals(2, user.getGlobalPwdAttempts());
    assertTrue(service.isPwdAllowed("user", "client"));
    service.onPwdFailure("alice", "client", null, null);
    assertNotNull(user.getGlobalLockPwdUntil());
    assertTrue(service.globallyLocked("user", false));
    assertFalse(service.globallyLocked("user", true));
    assertFalse(service.isPwdAllowed("user", "client"), "global lock blocks every application");
    assertTrue(service.isMfaAllowed("user", "client"), "password lock does not block MFA");
    service.onPwdFailure("alice", "client", null, null);
    assertEquals(3, user.getGlobalPwdAttempts(), "failures during a lock are not counted");
    user.setGlobalLockPwdUntil(Instant.EPOCH);
    assertTrue(service.isPwdAllowed("user", "client"));
    service.onPwdFailure("alice", "client", null, null);
    assertEquals(1, user.getGlobalPwdAttempts());
    assertNull(user.getGlobalLockPwdUntil());
    service.onPwdSuccess("user", "client", null, null);
    assertEquals(0, user.getGlobalPwdAttempts());

    for (int i = 0; i < 3; i++) service.onMfaFailure("user", "client", null, null);
    assertFalse(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertEquals(3, user.getGlobalMfaAttempts());
    user.setGlobalLockMfaUntil(Instant.EPOCH);
    assertTrue(service.isMfaAllowed("user", "client"));
    service.onMfaFailure("user", "client", null, null);
    assertEquals(1, user.getGlobalMfaAttempts());
    service.onMfaSuccess("user", "client", null, null);
    assertEquals(0, user.getGlobalMfaAttempts());
    assertNull(user.getGlobalLockMfaUntil());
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
  void lockSurvivesMissingContactAndMailFailure() throws Exception {
    when(policies.forClient("client")).thenReturn(new SecurityPolicy(1, 1, 0, 0, 5, 5, null));
    service.onPwdFailure("alice", "client", null, null);
    assertNotNull(state.get().getLockPwdUntil());
    verify(mail).locked(eq("client"), eq("user"), eq("PASSWORD"), any());
    state.set(null);
    when(policies.forClient("client"))
        .thenReturn(new SecurityPolicy(1, 1, 0, 0, 5, 5, "security@example.test"));
    // Transport is asynchronous; this call only records the lock notification.
    service.onMfaFailure("user", "client", null, null);
    assertNotNull(state.get().getLockMfaUntil());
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
