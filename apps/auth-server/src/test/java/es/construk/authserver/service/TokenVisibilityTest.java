package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;

class TokenVisibilityTest extends AdminServiceFixture {
  String accessToken = "a".repeat(43), refreshToken = "r".repeat(43);
  Token token;
  RevokeService revoke;
  TokenIntrospectionService introspection;
  PairwiseSubjectService pairwiseSubjects;
  es.construk.authserver.jpa.repository.UserProfileRepository profiles =
      mock(es.construk.authserver.jpa.repository.UserProfileRepository.class);
  List<AccessTokenClaimsCustomizer> customizers = new ArrayList<>();

  @BeforeEach
  void tokenFixture() {
    revoke =
        new RevokeService(
            new ClientAuthenticationService(
                clients,
                encoder,
                mock(JwtService.class),
                mock(ClientAssertionReplayService.class),
                new ClientIdMetadataDocumentPolicy(
                    new es.construk.authserver.config.OidcProperties()),
                new ClientSecretVerificationGate(4),
                VerifiedClientSecretCache.disabled(),
                mock(es.construk.authserver.web.AuthenticationRateLimitFilter.class)),
            tokens,
            serviceTokens,
            grants);
    pairwiseSubjects = mock(PairwiseSubjectService.class);
    when(pairwiseSubjects.subjectForExisting(any(), anyString()))
        .thenAnswer(i -> i.getArgument(1));
    introspection =
        new TokenIntrospectionService(
            tokens, serviceTokens, new EffectiveRoles(userRoles, mock(es.construk.authserver.jpa.repository.UserGroupRepository.class)), audiences, pairwiseSubjects,
            profiles, customizers);
    token = new Token();
    token.setClient(client);
    token.setUser(user);
    user.setEnabled(true);
    token.setAccessToken(TokenDigests.digest(accessToken));
    token.setRefreshToken(TokenDigests.digest(refreshToken));
    token.setExpiresAt(Instant.now().plusSeconds(300));
    token.setRefreshExpiresAt(Instant.now().plusSeconds(600));
    token.setCreatedAt(Instant.now());
    token.setScopes("openid profile email");
    token.setTokenType("Bearer");
    token.setFamily(family("family"));
    when(grants.lock("family")).thenReturn(Optional.of(token.getFamily()));
    when(tokens.findByAccessToken(TokenDigests.digest(accessToken))).thenReturn(Optional.of(token));
    when(tokens.findByRefreshToken(TokenDigests.digest(refreshToken)))
        .thenReturn(Optional.of(token));
  }

  @Test
  void profileDataAndExtensionClaimsFollowScopesAndTokenKind() {
    var profile = new UserProfile(user.getUserId());
    profile.setLocale("es-ES");
    profile.setTimeZone("Europe/Madrid");
    profile.setPhone("+34600000000");
    profile.setDisplayName("  Ana García ");
    when(profiles.findById(user.getUserId())).thenReturn(Optional.of(profile));
    customizers.add((c, sub, scope, aud) -> Map.of("urn:test:ext", sub));

    var plain = introspection.introspect(accessToken, "access_token").claims();
    assertEquals("es-ES", plain.get("locale"));
    assertEquals("Ana García", plain.get("name"));
    assertEquals("Europe/Madrid", plain.get("zoneinfo"));
    assertFalse(plain.containsKey("phone_number"));
    assertEquals(user.getUserId(), plain.get("urn:test:ext"));
    assertFalse(
        introspection.introspect(refreshToken, "refresh_token").claims().containsKey("urn:test:ext"));

    token.setScopes("openid phone");
    var phone = introspection.introspect(accessToken, "access_token").claims();
    assertEquals("+34600000000", phone.get("phone_number"));
    assertFalse(phone.containsKey("locale"));

    profile.setPhone(" ");
    profile.setLocale(null);
    token.setScopes("openid profile phone");
    var empty = introspection.introspect(accessToken, "access_token").claims();
    assertFalse(empty.containsKey("phone_number"));
    assertFalse(empty.containsKey("locale"));
  }

  @Test
  void userInfoDisclosesOnlyConsentedClaimsAndRejectsInactiveCredentials() {
    var claims = introspection.introspect(accessToken, "access_token").claims();
    assertEquals("user", claims.get("sub"));
    assertEquals("alice", claims.get("name"));
    assertEquals(false, claims.get("email_verified"));
    token.setScopes("openid");
    assertFalse(
        introspection.introspect(accessToken, "access_token").claims().containsKey("email"));
    assertFalse(
        introspection.introspect(accessToken, "access_token").claims().containsKey("name"));
    token.setRevoked(true);
    invalidInfo();
    token.setRevoked(false);
    token.setReuseDetected(true);
    invalidInfo();
    token.setReuseDetected(false);
    user.setEnabled(false);
    invalidInfo();
    user.setEnabled(true);
    token.setExpiresAt(Instant.EPOCH);
    invalidInfo();
    token.setExpiresAt(Instant.now().plusSeconds(300));
    token.setAccessToken("different");
    invalidInfo();
    for (String value : Arrays.asList(null, "short", refreshToken))
      assertFalse(introspection.introspect(value, "access_token").active());
    when(tokens.findByAccessToken(TokenDigests.digest(accessToken))).thenReturn(Optional.empty());
    token.setAccessToken(accessToken);
    when(tokens.findByAccessToken(accessToken)).thenReturn(Optional.of(token));
    assertFalse(introspection.introspect(accessToken, "access_token").active());
    verify(tokens, never()).findByAccessToken(accessToken);
  }

  @Test
  void introspectionAndUserInfoUseTheRegisteredClientSubject() {
    when(pairwiseSubjects.subjectForExisting(client, "user")).thenReturn("pairwise-user");

    var result = introspection.introspect(accessToken, "access_token");

    assertEquals("pairwise-user", result.sub());
    assertEquals("pairwise-user", result.claims().get("sub"));
    assertEquals("client", result.claims().get("client_id"));
  }

  @Test
  void explicitUserInfoClaimsCanBeRequestedWithoutTheirScopeAndStayDestinationBound() {
    client.setAllowedClaims(Set.of("email", "name"));
    token.getFamily().getGrant().setClaimsRequest("{\"userinfo\":{\"email\":null}}");
    token.setScopes("openid");

    var claims = introspection.introspect(accessToken, "access_token").claims();

    assertEquals("user", claims.get("sub"));
    assertEquals("alice@example.test", claims.get("email"));
    assertFalse(claims.containsKey("email_verified"));
    assertFalse(claims.containsKey("name"));
  }

  @Test
  void explicitUserInfoClaimsAreAddedToClaimsRequestedByScopes() {
    client.setAllowedClaims(Set.of("name"));
    token.getFamily().getGrant().setClaimsRequest("{\"userinfo\":{\"name\":null}}");

    var claims = introspection.introspect(accessToken, "access_token").claims();

    assertEquals("alice", claims.get("name"));
    assertEquals("alice", claims.get("preferred_username"));
    assertEquals("alice@example.test", claims.get("email"));
    assertEquals(false, claims.get("email_verified"));
  }

  @Test
  void requestedClaimsOmitAbsentProfileFieldsAndRetainOnlyRequestedOptionalClaims() {
    user.setUsername(null);
    user.setEmail(null);
    var requested =
        es.construk.authserver.util.OidcClaimsRequest.parse(
            "{\"userinfo\":{\"name\":null,\"email\":null}}");

    var claims = IdentityClaims.forRequestedUser(user, "pairwise-user", requested, "userinfo");

    assertEquals(Map.of("sub", "pairwise-user"), claims);
    Map<String, Object> mixed =
        new LinkedHashMap<>(
            Map.of(
                "sub", "pairwise-user",
                "name", "Alice",
                "preferred_username", "alice",
                "email", "alice@example.test",
                "email_verified", false,
                "scope", "openid profile email"));
    IdentityClaims.retainRequestedOptionalClaims(mixed, Set.of("name", "email_verified"));

    assertEquals(Set.of("sub", "name", "email_verified", "scope"), mixed.keySet());
  }

  void invalidInfo() {
    assertFalse(introspection.introspect(accessToken, "access_token").active());
  }

  @Test
  void introspectionChecksBothExpiriesAndFiltersAuthoritiesByAudience() {
    Role local = role(1L, "reader");
    Role foreign = role(2L, "admin");
    foreign.setApp(app(2L, "FOREIGN"));
    UserRole localLink = new UserRole();
    localLink.setRole(local);
    UserRole foreignLink = new UserRole();
    foreignLink.setRole(foreign);
    when(userRoles.findByIdUserId("user")).thenReturn(List.of(localLink, foreignLink));
    var result = introspection.introspect(accessToken, null);
    assertTrue(result.active());
    assertEquals(List.of("ROLE_APP_reader"), result.claims().get("roles"));
    token.setAudience("AUD");
    when(audiences.findByAud("AUD")).thenReturn(Optional.of(audience));
    assertEquals("AUD", introspection.introspect(accessToken, "access_token").audience());
    audience.setApp(app(3L, "GLOBAL"));
    assertEquals(
        List.of("ROLE_GLOBAL_user"),
        introspection.introspect(accessToken, "access_token").claims().get("roles"));
    token.setAudience(null);
    client.setApp(null);
    token.setScopes("openid");
    assertEquals(
        List.of(), introspection.introspect(accessToken, "unknown").claims().get("roles"));
    for (String hint : Arrays.asList(null, "refresh_token", "unknown")) {
      assertEquals(token.getRefreshExpiresAt(), introspection.introspect(refreshToken, hint).exp());
    }
    token.setRevoked(true);
    assertFalse(introspection.introspect(accessToken, null).active());
    token.setRevoked(false);
    token.setReuseDetected(true);
    assertFalse(introspection.introspect(accessToken, null).active());
    token.setReuseDetected(false);
    user.setEnabled(false);
    assertFalse(introspection.introspect(accessToken, null).active());
    user.setEnabled(true);
    for (Instant expiry : Arrays.asList(null, Instant.EPOCH)) {
      token.setExpiresAt(expiry);
      assertFalse(introspection.introspect(accessToken, "access_token").active());
      token.setRefreshExpiresAt(expiry);
      assertFalse(introspection.introspect(refreshToken, "refresh_token").active());
    }
    for (String value : Arrays.asList(null, "short", "z".repeat(43)))
      assertFalse(introspection.introspect(value, null).active());
    token.setExpiresAt(Instant.now().plusSeconds(300));
    when(tokens.findByAccessToken(TokenDigests.digest(accessToken))).thenReturn(Optional.empty());
    token.setAccessToken(accessToken);
    when(tokens.findByAccessToken(accessToken)).thenReturn(Optional.of(token));
    assertFalse(introspection.introspect(accessToken, null).active());
    verify(tokens, never()).findByAccessToken(accessToken);
    token.setAccessToken("mismatch");
    assertFalse(introspection.introspect(accessToken, null).active());
    when(tokens.findByRefreshToken(TokenDigests.digest(refreshToken))).thenReturn(Optional.empty());
    token.setRefreshToken(refreshToken);
    token.setRefreshExpiresAt(Instant.now().plusSeconds(300));
    when(tokens.findByRefreshToken(refreshToken)).thenReturn(Optional.of(token));
    assertFalse(introspection.introspect(refreshToken, "refresh_token").active());
    verify(tokens, never()).findByRefreshToken(refreshToken);
    token.setRefreshToken("mismatch");
    assertFalse(introspection.introspect(refreshToken, "refresh_token").active());
  }

  @Test
  void revocationAuthenticatesUnknownTokensAndCannotRevokeAnotherClientsToken() {
    for (String value : Arrays.asList(null, "short", "z".repeat(43)))
      revoke.revoke(null, value, null, "client", null);
    verify(tokens, never()).save(any());
    Client other = new Client("other");
    token.setClient(other);
    revoke.revoke(null, accessToken, "access_token", "client", null);
    verify(tokens, never()).save(any());
    token.setClient(client);
    for (String hint : Arrays.asList(null, "access_token", "refresh_token", "unknown")) {
      token.setRevoked(false);
      revoke.revoke(null, accessToken, hint, "client", null);
      assertTrue(token.isRevoked());
      token.setRevoked(false);
      revoke.revoke(null, refreshToken, hint, "client", null);
      assertTrue(token.isRevoked());
    }
    verify(grants, times(4)).revokeLocked(token.getFamily(), "TOKEN_REVOCATION");
    when(tokens.findByAccessToken(TokenDigests.digest(accessToken))).thenReturn(Optional.empty());
    when(tokens.findByRefreshToken(TokenDigests.digest(refreshToken))).thenReturn(Optional.empty());
    token.setAccessToken(accessToken);
    token.setRefreshToken(refreshToken);
    when(tokens.findByAccessToken(accessToken)).thenReturn(Optional.of(token));
    when(tokens.findByRefreshToken(refreshToken)).thenReturn(Optional.of(token));
    revoke.revoke(null, accessToken, null, "client", null);
    revoke.revoke(null, refreshToken, null, "client", null);
    verify(grants, times(4)).revokeLocked(token.getFamily(), "TOKEN_REVOCATION");
    verify(grants, never()).revokeExistingForUser(any(), any(), any());
    token.setAccessToken("wrong");
    token.setRefreshToken("wrong");
    clearInvocations(tokens);
    revoke.revoke(null, accessToken, "refresh_token", "client", null);
    revoke.revoke(null, refreshToken, "access_token", "client", null);
    verify(tokens, never()).save(any());
  }

  @Test
  void serviceTokenRevocationIsClientBoundAndIdempotent() {
    String serviceAccess = "s".repeat(43);
    var serviceToken = new es.construk.authserver.jpa.entity.ServiceAccessToken();
    serviceToken.setClient(client);
    serviceToken.setAccessToken(TokenDigests.digest(serviceAccess));
    when(serviceTokens.findByAccessTokenForUpdate(TokenDigests.digest(serviceAccess)))
        .thenReturn(Optional.of(serviceToken));

    Client other = new Client("other");
    when(clients.findById("other")).thenReturn(Optional.of(other));
    revoke.revoke(null, serviceAccess, "access_token", "other", null);
    assertNull(serviceToken.getRevokedAt());
    verify(serviceTokens, never()).save(any());

    revoke.revoke(null, serviceAccess, "access_token", "client", null);
    assertNotNull(serviceToken.getRevokedAt());
    assertEquals("TOKEN_REVOCATION", serviceToken.getRevocationReason());
    verify(serviceTokens).save(serviceToken);

    clearInvocations(serviceTokens);
    revoke.revoke(null, serviceAccess, "access_token", "client", null);
    verify(serviceTokens, never()).save(any());
  }
}
