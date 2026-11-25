package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.exception.*;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.util.TokenDigests;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.jupiter.api.*;
import org.mockito.*;

class TokenExchangeCoverageTest extends AdminServiceFixture {
  @Mock JwtService jwt;
  @Mock AuthorizationService authorization;
  @Mock AccountSecurityService security;
  TokenService service;
  PairwiseSubjectService pairwiseSubjects;
  JWTClaimsSet latestIdTokenClaims;
  JWTClaimsSet latestAccessTokenClaims;
  String customizerSubject;
  final String credential = "a".repeat(43),
      verifier = "v".repeat(43),
      redirect = "https://client.test/cb";
  AuthCode code;

  @BeforeEach
  void tokenSetup() throws Exception {
    pairwiseSubjects = mock(PairwiseSubjectService.class);
    when(pairwiseSubjects.subjectForIssuance(any(), anyString()))
        .thenAnswer(i -> i.getArgument(1));
    service =
        new TokenService(
            new TokenPolicy(new es.construk.authserver.config.OidcProperties()),
            List.of(
                (AccessTokenClaimsCustomizer)
                    (registeredClient, subject, scope, audience) -> {
                      customizerSubject = subject;
                      return Map.of();
                    }),
            codes,
            tokens,
            serviceTokens,
            jwt,
            new ClientAuthenticationService(
                clients,
                encoder,
                jwt,
                mock(ClientAssertionReplayService.class),
                new ClientIdMetadataDocumentPolicy(
                    new es.construk.authserver.config.OidcProperties()),
                new ClientSecretVerificationGate(4),
                VerifiedClientSecretCache.disabled(),
                mock(es.construk.authserver.web.AuthenticationRateLimitFilter.class)),
            authorization,
            audiences,
            security,
            grants,
            users,
            pairwiseSubjects);
    when(clients.findById("client")).thenReturn(Optional.of(client));
    when(grants.create(any(), any(), any(), any(), any()))
        .thenAnswer(i -> family(UUID.randomUUID().toString()));
    client.setRequirePkce(true);
    client.setAccessTokenTtl(900);
    client.setIdTokenTtl(900);
    client.setRefreshTokenTtl(3600);
    for (String scope : List.of("openid", "offline_access")) {
      var allowed = new ClientScope();
      allowed.setClient(client);
      allowed.setScope(scope);
      client.getAllowedScopes().add(allowed);
    }
    when(security.isPwdAllowed("user", "client")).thenReturn(true);
    when(security.isMfaAllowed("user", "client")).thenReturn(true);
    when(jwt.getIssuer()).thenReturn("https://issuer.test");
    when(jwt.signAccessToken(any()))
        .thenAnswer(
            i -> {
              Consumer<JWTClaimsSet.Builder> customize = i.getArgument(0);
              var claims = new JWTClaimsSet.Builder();
              customize.accept(claims);
              latestAccessTokenClaims = claims.build();
              return "signed-access-token";
            });
    when(jwt.signIdToken(anyString(), anyString(), any()))
        .thenAnswer(
            i -> {
              Consumer<com.nimbusds.jwt.JWTClaimsSet.Builder> customize = i.getArgument(2);
              var claims = new com.nimbusds.jwt.JWTClaimsSet.Builder();
              customize.accept(claims);
              latestIdTokenClaims = claims.build();
              return "signed-id-token";
            });
    when(tokens.save(any()))
        .thenAnswer(
            i -> {
              Token t = i.getArgument(0);
              if (t.getId() == null) t.setId(UUID.randomUUID().toString());
              return t;
            });
    code = validCode();
    when(codes.findByCodeForUpdate(TokenDigests.digest(credential)))
        .thenAnswer(i -> Optional.of(code));
    when(codes.findById(TokenDigests.digest(credential))).thenAnswer(i -> Optional.of(code));
  }

  AuthCode validCode() throws Exception {
    var c = new AuthCode();
    c.setCode(TokenDigests.digest(credential));
    c.setClient(client);
    c.setUser(user);
    c.setScopes("openid");
    c.setExpiresAt(Instant.now().plusSeconds(300));
    c.setRedirectUri(redirect);
    c.setCodeChallengeMethod("S256");
    c.setCodeChallenge(
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII))));
    return c;
  }

  Map<String, Object> exchange(String v) {
    return service.exchangeCodeForTokens(null, credential, redirect, "client", null, v);
  }

  @Test
  void aConcurrentlyDeletedCodeProducesInvalidGrantInsteadOfAnUnhandledPersistenceException() {
    var persistence = mock(jakarta.persistence.EntityManager.class);
    org.springframework.test.util.ReflectionTestUtils.setField(
        service, "entityManager", persistence);
    doThrow(new jakarta.persistence.EntityNotFoundException()).when(persistence).refresh(code);
    assertEquals(
        "invalid_grant",
        assertThrows(OAuthJsonException.class, () -> exchange(verifier)).getCode());
    reset(persistence);
    doNothing()
        .doThrow(new jakarta.persistence.EntityNotFoundException())
        .when(persistence)
        .refresh(code);
    assertEquals(
        "invalid_grant",
        assertThrows(OAuthJsonException.class, () -> exchange(verifier)).getCode());
    verify(tokens, never()).save(any());
  }

  @Test
  void accessOnlyAndOfflineTokensAreStoredAsDigests() throws Exception {
    var access = exchange(verifier);
    assertTrue(code.isUsed());
    assertFalse(access.containsKey("refresh_token"));
    verify(tokens)
        .save(
            argThat(t -> t.getAccessToken().startsWith("sha256:") && t.getRefreshToken() == null));
    code = validCode();
    code.setScopes("openid offline_access");
    when(audiences.findAudValuesByClientId("client")).thenReturn(List.of("AUD"));
    var offline = exchange(verifier);
    assertTrue(offline.containsKey("refresh_token"));
    verify(tokens)
        .save(argThat(t -> "AUD".equals(t.getAudience()) && t.getRefreshExpiresAt() != null));
    code = validCode();
    when(audiences.findAudValuesByClientId("client")).thenReturn(List.of("A", "B"));
    assertThrows(OAuthJsonException.class, () -> exchange(verifier));
    when(audiences.findAudValuesByClientId("client")).thenReturn(List.of());
    client.setApp(null);
    code = validCode();
    assertNotNull(exchange(verifier).get("access_token"));
    client.setApp(app(1L, null));
    code = validCode();
    assertNotNull(exchange(verifier).get("access_token"));
  }

  @Test
  void accessAndIdentityTokensExposeTheSamePairwiseSubjectWhileCustomizersKeepLocalIdentity() {
    client.setAccessTokenFormat(es.construk.authserver.data.internal.AccessTokenFormat.JWT);
    when(pairwiseSubjects.subjectForIssuance(client, "user")).thenReturn("pairwise-subject");
    var body = exchange(verifier);

    assertEquals("signed-access-token", body.get("access_token"));
    assertEquals("pairwise-subject", latestAccessTokenClaims.getSubject());
    assertEquals("pairwise-subject", latestIdTokenClaims.getSubject());
    assertEquals("user", customizerSubject);
    assertEquals("signed-id-token", body.get("id_token"));
    verify(pairwiseSubjects).subjectForIssuance(client, "user");
  }

  @Test
  void exchangeRejectsConsumedExpiredDisabledMismatchedAndLockedCredentials() throws Exception {
    List<Consumer<AuthCode>> bad =
        List.of(
            c -> c.setUsed(true),
            c -> c.setExpiresAt(Instant.EPOCH),
            c -> c.getUser().setEnabled(false),
            c -> c.setClient(new Client("another")),
            c -> c.setRedirectUri("https://other.test"),
            c -> c.setCode("mismatched"));
    for (var mutation : bad) {
      user.setEnabled(true);
      code = validCode();
      mutation.accept(code);
      assertThrows(OAuthJsonException.class, () -> exchange(verifier));
    }
    user.setEnabled(true);
    code = validCode();
    when(security.isPwdAllowed("user", "client")).thenReturn(false);
    assertThrows(OAuthJsonException.class, () -> exchange(verifier));
    when(security.isPwdAllowed("user", "client")).thenReturn(true);
    when(security.isMfaAllowed("user", "client")).thenReturn(false);
    assertThrows(OAuthJsonException.class, () -> exchange(verifier));
    when(security.isMfaAllowed("user", "client")).thenReturn(true);
    doThrow(new PasswordExpiredException())
        .when(security)
        .enforcePasswordAgeOrThrow("user", "client");
    assertThrows(OAuthJsonException.class, () -> exchange(verifier));
    assertThrows(
        OAuthJsonException.class,
        () ->
            service.exchangeCodeForTokens(
                null, "b".repeat(43), redirect, "client", null, verifier));
  }

  @Test
  void pkceHandlesMissingMalformedAndIncorrectChallenges() throws Exception {
    for (String v : Arrays.asList(null, "short", "z".repeat(43))) {
      code = validCode();
      assertThrows(OAuthJsonException.class, () -> exchange(v));
    }
    for (String challenge : Arrays.asList(null, " ", "short")) {
      code = validCode();
      code.setCodeChallenge(challenge);
      assertThrows(OAuthJsonException.class, () -> exchange(verifier));
    }
    code = validCode();
    code.setCodeChallengeMethod("plain");
    assertThrows(OAuthJsonException.class, () -> exchange(verifier));
    client.setConfidential(true);
    client.setClientSecretHash("hash");
    client.setTokenEndpointAuthMethod("client_secret_basic");
    client.setRequirePkce(false);
    when(encoder.matches("secret", "hash")).thenReturn(true);
    for (String challenge : Arrays.asList(null, " "))
      for (String v : Arrays.asList(null, " ")) {
        code = validCode();
        code.setCodeChallenge(challenge);
        assertNotNull(
            service
                .exchangeCodeForTokens(
                    basic("client", "secret"), credential, redirect, "client", null, v)
                .get("access_token"));
      }
    code = validCode();
    code.setCodeChallenge(null);
    assertThrows(
        OAuthJsonException.class,
        () ->
            service.exchangeCodeForTokens(
                basic("client", "secret"), credential, redirect, "client", null, verifier));
  }

  Token refresh() {
    user.setEnabled(true);
    var t = new Token();
    t.setId("old");
    t.setRefreshToken(TokenDigests.digest(credential));
    t.setClient(client);
    t.setUser(user);
    t.setScopes("openid");
    t.setFamily(family("family"));
    t.setRefreshExpiresAt(Instant.now().plusSeconds(600));
    when(tokens.findByRefreshToken(TokenDigests.digest(credential))).thenReturn(Optional.of(t));
    when(grants.lock("family")).thenReturn(Optional.of(t.getFamily()));
    return t;
  }

  @Test
  void refreshKeepsClientIdFallbackWhenClientHasNoApp() {
    client.setApp(null);
    Token old = refresh();
    old.setAudience("client");
    when(tokens.findByRefreshTokenForUpdate(TokenDigests.digest(credential)))
        .thenReturn(Optional.of(old));

    var result = service.exchangeRefreshToken(null, credential, "client", null);
    assertNotNull(result.get("refresh_token"));
    verify(tokens)
        .save(
            argThat(
                saved ->
                    "old".equals(saved.getParentRefreshId())
                        && "client".equals(saved.getAudience())));
  }

  private String basic(String clientId, String secret) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void refreshRotationEnforcesOwnershipExpiryAndReuseDetection() {
    for (String audience : Arrays.asList(null, "AUD")) {
      Token t = refresh();
      t.setAudience(audience);
      when(audiences.findAudValuesByClientId("client"))
          .thenReturn(audience == null ? List.of() : List.of(audience));
      when(tokens.findByRefreshTokenForUpdate(TokenDigests.digest(credential)))
          .thenReturn(Optional.of(t));
      var result = service.exchangeRefreshToken(null, credential, "client", null);
      assertNotNull(result.get("refresh_token"));
      assertTrue(t.isRevoked());
      assertNotNull(t.getReplacedByRefreshId());
    }
    List<Consumer<Token>> bad =
        List.of(
            t -> t.setClient(new Client("other")),
            t -> t.getUser().setEnabled(false),
            t -> t.setRevoked(true),
            t -> t.setRefreshExpiresAt(null),
            t -> t.setRefreshExpiresAt(Instant.EPOCH),
            t -> t.setRefreshToken("bad"));
    for (var mutation : bad) {
      Token t = refresh();
      mutation.accept(t);
      when(tokens.findByRefreshTokenForUpdate(TokenDigests.digest(credential)))
          .thenReturn(Optional.of(t));
      assertThrows(
          OAuthJsonException.class,
          () -> service.exchangeRefreshToken(null, credential, "client", null));
    }
    for (boolean alreadyDetected : new boolean[] {false, true}) {
      Token t = refresh();
      if (alreadyDetected) t.setReuseDetected(true);
      else t.setReplacedByRefreshId("new");
      when(tokens.findByRefreshTokenForUpdate(TokenDigests.digest(credential)))
          .thenReturn(Optional.of(t));
      assertThrows(
          RefreshTokenReuseException.class,
          () -> service.exchangeRefreshToken(null, credential, "client", null));
      assertTrue(t.isReuseDetected());
    }
    verify(grants, times(2)).revokeLocked(any(TokenFamily.class), eq("REFRESH_REUSE"));
    verify(grants, never()).revokeExistingForUser(any(), any(), any());
    assertThrows(
        OAuthJsonException.class,
        () -> service.exchangeRefreshToken(null, "b".repeat(43), "client", null));
  }
}
