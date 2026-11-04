package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.web.AuthenticationEvidence;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.mock.web.MockHttpSession;

class OpSessionManagerTest {
  final OpSessionRepository sessions = mock(OpSessionRepository.class);
  final OpClientBindingRepository bindings = mock(OpClientBindingRepository.class);
  final UserRepository users = mock(UserRepository.class);
  final OidcProperties properties = new OidcProperties();
  final OpSessionManager manager =
      new OpSessionManager(
          sessions, bindings, users, properties, mock(BackchannelLogoutService.class));
  final Map<String, OpSession> stored = new HashMap<>();
  final MockHttpSession browser = new MockHttpSession();
  final User user = new User();
  final AuthenticationEvidence evidence =
      new AuthenticationEvidence(Instant.now().minusSeconds(2), List.of("pwd"), 0);

  @BeforeEach
  void setup() {
    properties.setOpSessionMaxLifetimeSeconds(43_200);
    user.setUserId("user");
    user.setEnabled(true);
    when(users.findByUserIdForUpdate("user")).thenReturn(Optional.of(user));
    when(sessions.findForUpdate(anyString()))
        .thenAnswer(i -> Optional.ofNullable(stored.get(i.getArgument(0))));
    when(sessions.save(any()))
        .thenAnswer(
            i -> {
              OpSession s = i.getArgument(0);
              if (s.getId() == null) s.setId(UUID.randomUUID().toString());
              stored.put(s.getId(), s);
              return s;
            });
    when(bindings.save(any()))
        .thenAnswer(
            i -> {
              OpClientBinding b = i.getArgument(0);
              b.setId(UUID.randomUUID().toString());
              return b;
            });
  }

  @Test
  void preservesOneServerIdentityAndUpdatesMfaEvidenceWithinIdleAndAbsoluteBounds() {
    browser.setMaxInactiveInterval(60);
    String id = manager.current(browser, "user", evidence);
    assertNotEquals(browser.getId(), id);
    var op = stored.get(id);
    assertEquals("Navegador", op.getDeviceLabel());
    assertTrue(op.getExpiresAt().isBefore(op.getAbsoluteExpiresAt()));
    var mfa =
        new AuthenticationEvidence(evidence.authenticatedAt(), List.of("pwd", "mfa", "otp"), 0);
    assertEquals(id, manager.current(browser, "user", mfa));
    assertEquals("pwd mfa otp", op.getAuthenticationMethods());
    assertEquals(
        evidence.authenticatedAt().plusSeconds(properties.getOpSessionMaxLifetimeSeconds()),
        op.getAbsoluteExpiresAt());
    browser.setMaxInactiveInterval(100_000);
    manager.current(browser, "user", mfa);
    assertEquals(op.getAbsoluteExpiresAt(), op.getExpiresAt());
    browser.setMaxInactiveInterval(-1);
    manager.current(browser, "user", mfa);
    assertEquals(op.getAbsoluteExpiresAt(), op.getExpiresAt());
  }

  @Test
  void changedServerCeilingAppliesWhenFreshAuthenticationRenewsTheSession() {
    String id = manager.current(browser, "user", evidence);
    Instant originalExpiry = stored.get(id).getAbsoluteExpiresAt();
    properties.setOpSessionMaxLifetimeSeconds(60);
    assertEquals(id, manager.current(browser, "user", evidence));
    assertEquals(originalExpiry, stored.get(id).getAbsoluteExpiresAt());
    var fresh = new AuthenticationEvidence(Instant.now(), List.of("pwd"), 0);
    assertEquals(id, manager.current(browser, "user", fresh));
    assertEquals(fresh.authenticatedAt().plusSeconds(60), stored.get(id).getAbsoluteExpiresAt());
  }

  @Test
  void closedSessionRetainsAReferenceAndCannotBeSilentlyReestablished() {
    String id = manager.current(browser, "user", evidence);
    manager.close(browser);
    Instant revoked = stored.get(id).getRevokedAt();
    manager.close(browser);
    assertEquals(revoked, stored.get(id).getRevokedAt());
    assertNull(manager.current(browser, "user", evidence));
    assertEquals(
        "login_required",
        assertThrows(OAuthJsonException.class, () -> manager.requireActive(id, "user")).getCode());
    String replacement =
        manager.current(
            browser, "user", new AuthenticationEvidence(Instant.now(), List.of("pwd"), 0));
    assertNotEquals(id, replacement);
    assertNotNull(manager.requireActive(replacement, "user"));
    manager.close(null);
    manager.close(new MockHttpSession());
  }

  @Test
  void staleExpiredDisabledAndForeignSubjectsCannotReuseTheBrowserAuthentication() {
    assertNull(manager.current(browser, "user", null));
    String id = manager.current(browser, "user", evidence);
    var op = stored.get(id);
    assertNull(manager.current(browser, "foreign", evidence));
    op.setExpiresAt(Instant.EPOCH);
    assertNull(manager.current(browser, "user", evidence));
    String next =
        manager.current(
            browser, "user", new AuthenticationEvidence(Instant.now(), List.of("pwd"), 0));
    assertNotEquals(id, next);
    assertEquals("REAUTHENTICATED", op.getRevocationReason());
    user.setEnabled(false);
    assertNull(
        manager.current(
            browser,
            "user",
            new AuthenticationEvidence(stored.get(next).getAuthenticatedAt(), List.of("pwd"), 0)));
    user.setEnabled(true);
    stored.get(next).setAbsoluteExpiresAt(Instant.EPOCH);
    assertNull(
        manager.current(
            browser,
            "user",
            new AuthenticationEvidence(stored.get(next).getAuthenticatedAt(), List.of("pwd"), 0)));
  }

  @Test
  void deletedSessionRequiresFreshPasswordAndOldEvidenceCannotExtendAbsoluteLifetime() {
    String id = manager.current(browser, "user", evidence);
    stored.clear();
    assertNull(manager.current(browser, "user", evidence));
    assertThrows(OAuthJsonException.class, () -> manager.requireActive(id, "user"));
    manager.close(browser);
    assertNotNull(
        manager.current(
            browser, "user", new AuthenticationEvidence(Instant.now(), List.of("pwd"), 0)));
    var old = new AuthenticationEvidence(Instant.now().minusSeconds(50_000), List.of("pwd"), 0);
    assertNull(manager.current(new MockHttpSession(), "user", old));
  }

  @Test
  void bindingRequiresALiveOwnedSessionAndCannotReopenARevokedBinding() {
    String id = manager.current(browser, "user", evidence);
    Client client = new Client("client");
    var binding = manager.bind(id, "user", client);
    assertSame(stored.get(id), binding.getSession());
    when(bindings.findBySession_IdAndClient_ClientId(id, "client"))
        .thenReturn(Optional.of(binding));
    assertSame(binding, manager.bind(id, "user", client));
    binding.setRevokedAt(Instant.now());
    assertThrows(OAuthJsonException.class, () -> manager.bind(id, "user", client));
    assertThrows(OAuthJsonException.class, () -> manager.bind(id, "other", client));
  }

  @Test
  void accountSwitchRequiresFreshCredentialsAndCannotReassignTheOldOpSession() {
    String id = manager.current(browser, "user", evidence);
    var other = new User();
    other.setUserId("other");
    other.setEnabled(true);
    when(users.findByUserIdForUpdate("other")).thenReturn(Optional.of(other));
    assertNull(manager.current(browser, "other", evidence));
    String next =
        manager.current(
            browser, "other", new AuthenticationEvidence(Instant.now(), List.of("pwd"), 0));
    assertNotEquals(id, next);
    assertSame(user, stored.get(id).getUser());
    assertEquals("REAUTHENTICATED", stored.get(id).getRevocationReason());
    assertSame(other, stored.get(next).getUser());
  }
}
