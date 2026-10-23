package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.web.server.ResponseStatusException;

class RecentIdentityAuthenticationTest {
  final TokenRepository tokens = mock(TokenRepository.class);
  final GrantLifecycleService grants = mock(GrantLifecycleService.class);
  final PairwiseSubjectService pairwiseSubjects = mock(PairwiseSubjectService.class);
  final RecentIdentityAuthentication service =
      new RecentIdentityAuthentication(tokens, grants, pairwiseSubjects);
  final Instant now = Instant.now();
  final String raw = "a".repeat(64);
  final User user = new User();
  final Token token = new Token();
  final TokenFamily family = new TokenFamily();
  final AuthorizationGrant grant = new AuthorizationGrant();
  final OpClientBinding binding = new OpClientBinding();
  final OpSession session = new OpSession();

  @BeforeEach
  void fixture() {
    user.setUserId("owner");
    var client = new Client("client");
    token.setAccessToken(TokenDigests.digest(raw));
    token.setUser(user);
    token.setClient(client);
    token.setFamily(family);
    family.setId("family-1");
    token.setExpiresAt(now.plusSeconds(600));
    family.setGrant(grant);
    family.setExpiresAt(now.plusSeconds(600));
    grant.setUser(user);
    grant.setClient(client);
    grant.setAuthenticatedAt(now.minusSeconds(1));
    grant.setAuthenticationMethods("pwd email");
    grant.setBinding(binding);
    grant.setExpiresAt(now.plusSeconds(600));
    binding.setSession(session);
    binding.setClient(client);
    session.setUser(user);
    session.setExpiresAt(now.plusSeconds(600));
    session.setAbsoluteExpiresAt(now.plusSeconds(3600));
    when(tokens.findByAccessToken(TokenDigests.digest(raw))).thenReturn(Optional.of(token));
    when(grants.lock("family-1")).thenReturn(Optional.of(family));
    when(pairwiseSubjects.subjectForExisting(any(), anyString()))
        .thenAnswer(i -> i.getArgument(1));
    authenticate("owner", true);
  }

  void authenticate(String sub, boolean admin) {
    java.util.List<org.springframework.security.core.GrantedAuthority> authorities =
        List.of(new SimpleGrantedAuthority(admin ? "ROLE_GLOBAL_superadmin" : "ROLE_GLOBAL_user"));
    var principal =
        new DefaultOAuth2AuthenticatedPrincipal(
            Map.of("sub", sub, "client_id", "client"), authorities);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new BearerTokenAuthentication(
                principal,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, raw, null, null),
                authorities));
  }

  @AfterEach
  void clear() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void freshOwnerOrAuthorizedSuperadminIsAccepted() {
    service.require("owner", false);
    verify(grants).lock("family-1");
    service.require("other", true);
    assertEquals(
        403,
        assertThrows(ResponseStatusException.class, () -> service.require("other", false))
            .getStatusCode()
            .value());
    authenticate("owner", false);
    assertThrows(ResponseStatusException.class, () -> service.require("other", true));
    authenticate("forged-subject", true);
    assertThrows(ResponseStatusException.class, () -> service.require("owner", true));
    SecurityContextHolder.clearContext();
    assertThrows(ResponseStatusException.class, () -> service.require("owner", false));
  }

  @Test
  void mfaRecencyRequiresActualAdmittedEvidence() {
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    grant.setAuthenticationMethods("pwd mfa unknown");
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    for (String method :
        List.of("otp", "urn:construk:amr:coordinate_card", "urn:construk:amr:recovery_code")) {
      grant.setAuthenticationMethods("pwd mfa " + method);
      assertEquals("owner", service.requireMfa("owner", false));
    }
  }

  static Stream<Consumer<RecentIdentityAuthenticationTest>> invalidProofs() {
    return Stream.of(
        f -> f.token.setAccessToken("sha256:altered"),
        f -> f.token.setRevoked(true),
        f -> f.token.setReuseDetected(true),
        f -> f.token.setExpiresAt(f.now.minusSeconds(1)),
        f -> f.user.setEnabled(false),
        f -> f.token.setFamily(null),
        f -> f.family.setId(null),
        f -> f.grant.setAuthenticatedAt(null),
        f -> f.grant.setAuthenticatedAt(f.now.minusSeconds(301)),
        f -> f.grant.setAuthenticatedAt(f.now.plusSeconds(60)),
        f -> f.grant.setAuthenticationMethods(null),
        f -> f.grant.setAuthenticationMethods("email"),
        f -> f.grant.setBinding(null),
        f -> f.binding.setRevokedAt(f.now),
        f -> f.session.setRevokedAt(f.now),
        f -> f.session.setExpiresAt(f.now.minusSeconds(1)),
        f -> f.session.setAbsoluteExpiresAt(f.now.minusSeconds(1)),
        f -> f.session.setSecurityEpoch(1),
        f -> f.session.setUser(f.otherUser()),
        f -> f.session.setUser(null),
        f -> f.binding.setClient(new Client("other-client")),
        f -> f.binding.setClient(null),
        f -> f.grant.setUser(f.otherUser()),
        f -> f.grant.setClient(new Client("other-client")),
        f ->
            when(f.tokens.findByAccessToken(TokenDigests.digest(f.raw)))
                .thenReturn(Optional.empty()));
  }

  @ParameterizedTest
  @MethodSource("invalidProofs")
  void staleRevokedMissingOrForgedProofIsRejected(
      Consumer<RecentIdentityAuthenticationTest> change) {
    change.accept(this);
    assertEquals(
        403,
        assertThrows(ResponseStatusException.class, () -> service.require("owner", false))
            .getStatusCode()
            .value());
  }

  User otherUser() {
    var other = new User();
    other.setUserId("other");
    return other;
  }

  @Test
  void stepUpExpiresWithThePresentedGrantEvenIfAnotherSessionIsFresh() {
    // Only the grant behind the presented token counts; a fresh login elsewhere cannot refresh it.
    grant.setAuthenticationMethods("pwd mfa otp");
    assertEquals("owner", service.requireMfa("owner", false));
    grant.setAuthenticatedAt(now.minusSeconds(301));
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    assertThrows(ResponseStatusException.class, () -> service.require("owner", false));
  }

  @Test
  void passkeyStepUpNeedsAFreshUserVerifiedProofOnTheSameGrant() {
    grant.setAuthenticationMethods("pwd mfa urn:construk:amr:webauthn");
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    String webauthn = "urn:construk:amr:webauthn";
    grant.setFactorProof(new FactorProof(webauthn, now.minusSeconds(1), "cred", false, "p"));
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    grant.setFactorProof(new FactorProof(webauthn, now.minusSeconds(1), "cred", null, "p"));
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    grant.setFactorProof(new FactorProof(webauthn, now.minusSeconds(301), "cred", true, "p"));
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    grant.setFactorProof(new FactorProof(webauthn, now.minusSeconds(1), null, true, "p"));
    assertThrows(ResponseStatusException.class, () -> service.requireMfa("owner", false));
    grant.setFactorProof(new FactorProof(webauthn, now.minusSeconds(1), "cred", true, "p"));
    assertEquals("owner", service.requireMfa("owner", false));
  }

  @Test
  void recencyHasAnAbsoluteInclusiveBoundary() {
    assertTrue(RecentIdentityAuthentication.recent(now.minusSeconds(300), now));
    assertFalse(RecentIdentityAuthentication.recent(now.minusSeconds(300).minusNanos(1), now));
    assertTrue(RecentIdentityAuthentication.recent(now, now));
    assertFalse(RecentIdentityAuthentication.recent(now.plusNanos(1), now));
    assertFalse(RecentIdentityAuthentication.recent(null, now));
  }

  @Test
  void authoritiesWithoutAStringRepresentationCannotCauseAnExceptionOrGrantAccess() {
    java.util.List<org.springframework.security.core.GrantedAuthority> authorities =
        List.of(() -> null);
    var principal = new DefaultOAuth2AuthenticatedPrincipal(Map.of("sub", "owner"), authorities);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new BearerTokenAuthentication(
                principal,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, raw, null, null),
                authorities));
    service.require("owner", false);
    assertEquals(
        403,
        assertThrows(ResponseStatusException.class, () -> service.require("other", true))
            .getStatusCode()
            .value());
  }
}
