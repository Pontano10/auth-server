package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import org.junit.jupiter.api.*;

class GrantLifecycleServiceTest extends AdminServiceFixture {
  final AuthorizationGrantRepository grantRepo = mock(AuthorizationGrantRepository.class);
  final TokenFamilyRepository familyRepo = mock(TokenFamilyRepository.class);
  final OpClientBindingRepository bindingRepo = mock(OpClientBindingRepository.class);
  final OpSessionManager op = mock(OpSessionManager.class);
  GrantLifecycleService lifecycle;

  @BeforeEach
  void setupLifecycle() {
    lifecycle = new GrantLifecycleService(grantRepo, familyRepo, bindingRepo, tokens, op, users);
    when(grantRepo.save(any()))
        .thenAnswer(
            i -> {
              AuthorizationGrant g = i.getArgument(0);
              g.setId(UUID.randomUUID().toString());
              return g;
            });
    when(familyRepo.save(any()))
        .thenAnswer(
            i -> {
              TokenFamily f = i.getArgument(0);
              f.setId(UUID.randomUUID().toString());
              return f;
            });
  }

  AuthCode code() {
    var c = new AuthCode();
    c.setUser(user);
    c.setClient(client);
    c.setScopes("openid offline_access");
    c.setAuthenticatedAt(Instant.now().minusSeconds(30));
    c.setAuthenticationMethods("pwd otp mfa");
    return c;
  }

  @Test
  void familyOwnsItsIdentityAndGrantEvidenceWithoutExtendingTheRefreshDeadline() {
    var code = code();
    Instant now = Instant.now(), access = now.plusSeconds(60), refresh = now.plusSeconds(300);
    var f = lifecycle.create(code, now, access, refresh, "AUD");
    assertNotEquals(f.getId(), f.getGrant().getId());
    assertEquals(code.getScopes(), f.getGrant().getScopes());
    assertEquals(code.getAuthenticatedAt(), f.getGrant().getAuthenticatedAt());
    assertEquals(code.getAuthenticationMethods(), f.getGrant().getAuthenticationMethods());
    assertEquals(refresh, f.getExpiresAt());
    lifecycle.rotated(f, now.plusSeconds(290), now.plusSeconds(350));
    assertEquals(refresh, f.getRefreshExpiresAt());
    assertEquals(now.plusSeconds(350), f.getExpiresAt());
    assertEquals(f.getExpiresAt(), f.getGrant().getExpiresAt());
    var accessOnly = lifecycle.create(code, now, access, null, "AUD");
    assertNull(accessOnly.getRefreshExpiresAt());
    assertEquals(access, accessOnly.getExpiresAt());
  }

  @Test
  void invalidClosedAndForeignBindingsFailWithATokenProtocolError() {
    var code = code();
    var binding = new OpClientBinding();
    var session = new OpSession();
    session.setId("op");
    binding.setSession(session);
    binding.setClient(client);
    code.setBinding(binding);
    doThrow(new OAuthJsonException("login_required")).when(op).requireActive("op", "user");
    Instant now = Instant.now();
    assertEquals(
        "invalid_grant",
        assertThrows(
                OAuthJsonException.class,
                () -> lifecycle.create(code, now, now.plusSeconds(60), null, "AUD"))
            .getCode());
    doReturn(session).when(op).requireActive("op", "user");
    binding.setRevokedAt(now);
    assertThrows(
        OAuthJsonException.class,
        () -> lifecycle.create(code, now, now.plusSeconds(60), null, "AUD"));
    binding.setRevokedAt(null);
    binding.setClient(new Client("other"));
    assertThrows(
        OAuthJsonException.class,
        () -> lifecycle.create(code, now, now.plusSeconds(60), null, "AUD"));
    verify(grantRepo, never()).save(any());
  }

  @Test
  void batchRevocationMarksIndependentStateAndRetainsTheFirstTerminalReason() {
    var first = family("first");
    var second = family("second");
    when(familyRepo.findIdsForUser("user", "client"))
        .thenReturn(List.of("first", "missing", "second"));
    when(familyRepo.findForUpdate("first")).thenReturn(Optional.of(first));
    when(familyRepo.findForUpdate("second")).thenReturn(Optional.of(second));
    when(familyRepo.findById("first")).thenReturn(Optional.of(first));
    when(familyRepo.findById("second")).thenReturn(Optional.of(second));
    lifecycle.revokeExistingForUser("user", "client", "CONSENT_REVOKED");
    assertNotNull(first.getRevokedAt());
    assertNotNull(second.getRevokedAt());
    Instant original = first.getRevokedAt();
    lifecycle.revokeLocked(first, "REFRESH_REUSE");
    assertEquals(original, first.getRevokedAt());
    assertEquals("CONSENT_REVOKED", first.getRevocationReason());
    assertEquals("CONSENT_REVOKED", first.getGrant().getRevocationReason());
    verify(tokens, times(2)).revokeFamily("first");
    verify(tokens).revokeFamily("second");
  }

  @Test
  void effectiveStateRejectsRevokedExpiredAndMismatchedGrantOwnership() {
    for (Consumer<Token> change :
        List.<Consumer<Token>>of(
            t -> t.setFamily(null),
            t -> t.getFamily().setRevokedAt(Instant.now()),
            t -> t.getFamily().setReuseDetected(true),
            t -> t.getFamily().setExpiresAt(Instant.EPOCH),
            t -> t.getFamily().setGrant(null),
            t -> t.getFamily().getGrant().setRevokedAt(Instant.now()),
            t -> t.getFamily().getGrant().setExpiresAt(Instant.EPOCH),
            t -> {
              var other = new User();
              other.setUserId("other");
              t.getFamily().getGrant().setUser(other);
            },
            t -> t.getFamily().getGrant().setClient(new Client("other")))) {
      var token = new Token();
      token.setUser(user);
      token.setClient(client);
      token.setFamily(family("family"));
      assertTrue(GrantLifecycleService.active(token, Instant.now()));
      change.accept(token);
      assertFalse(GrantLifecycleService.active(token, Instant.now()));
    }
  }
}
