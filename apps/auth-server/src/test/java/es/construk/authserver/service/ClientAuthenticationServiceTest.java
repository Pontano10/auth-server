package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.Constants;
import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.web.AuthenticationRateLimitFilter;
import java.nio.charset.StandardCharsets;
import java.net.URI;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

class ClientAuthenticationServiceTest {
  private static final String CLIENT_ID = "test-client";
  private static final String ISSUER = "https://issuer.test";

  private final ClientRepository clients = mock(ClientRepository.class);
  private final PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
  private final JwtService jwtService = mock(JwtService.class);
  private final ClientAssertionReplayService replayService = mock(ClientAssertionReplayService.class);
  private final AuthenticationRateLimitFilter rateLimit = mock(AuthenticationRateLimitFilter.class);
  private final ClientAuthenticationService service =
      new ClientAuthenticationService(
          clients,
          passwordEncoder,
          jwtService,
          replayService,
          new ClientIdMetadataDocumentPolicy(new es.construk.authserver.config.OidcProperties()),
          new ClientSecretVerificationGate(1),
          VerifiedClientSecretCache.disabled(),
          rateLimit);

  private Client client;
  private RSAKey signingKey;

  @BeforeEach
  void setup() throws Exception {
    signingKey = new RSAKeyGenerator(2048).keyID("registered-key").generate();
    client = new Client(CLIENT_ID);
    client.setConfidential(true);
    client.setTokenEndpointAuthMethod("private_key_jwt");
    client.setTokenEndpointAuthSigningAlg("RS256");
    client.setClientJwks(new JWKSet(signingKey.toPublicJWK()).toString());
    when(clients.findById(CLIENT_ID)).thenReturn(Optional.of(client));
    when(jwtService.getIssuer()).thenReturn(ISSUER);
  }

  @Test
  void metadataDocumentClientIdNeedsAllowlistAndPublicPkceRegistration() {
    String clientId = "https://openclaw.example/.well-known/consgest-mcp.json";
    Client publicClient = new Client(clientId);
    publicClient.setRequirePkce(true);
    publicClient.setTokenEndpointAuthMethod("none");
    when(clients.findById(clientId)).thenReturn(Optional.of(publicClient));
    var properties = new es.construk.authserver.config.OidcProperties();
    var policy = new ClientIdMetadataDocumentPolicy(properties);
    var metadataClientAuth =
        new ClientAuthenticationService(
            clients,
            passwordEncoder,
            jwtService,
            replayService,
            policy,
            new ClientSecretVerificationGate(4),
            VerifiedClientSecretCache.disabled(),
            rateLimit);

    assertThrows(
        OAuthClientAuthException.class,
        () -> metadataClientAuth.authenticate(null, clientId, null, null, null));

    properties.setClientIdMetadataDocumentUrls(clientId);
    assertSame(
        publicClient,
        metadataClientAuth.authenticate(null, clientId, null, null, null));

    publicClient.setConfidential(true);
    assertThrows(
        OAuthClientAuthException.class,
        () -> metadataClientAuth.authenticate(null, clientId, null, null, null));
  }

  @Test
  void failedClientAuthenticationCannotChargeButVerifiedClientIsCharged() throws Exception {
    assertThrows(
        OAuthClientAuthException.class,
        () ->
            service.authenticate(
                null,
                CLIENT_ID,
                null,
                ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
                "invalid"));
    verifyNoInteractions(rateLimit);

    SignedJWT assertion = assertion(signingKey, JWSAlgorithm.RS256, "registered-key", null, null);
    assertSame(
        client,
        service.authenticate(
            null,
            CLIENT_ID,
            null,
            ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
            assertion.serialize()));
    verify(rateLimit).chargeAuthenticatedClient(client);
  }

  @Test
  void verifiesRegisteredRsaKeyAndConsumesAssertionId() throws Exception {
    SignedJWT assertion = assertion(signingKey, JWSAlgorithm.RS256, "registered-key", null, null);

    assertSame(client, authenticate(assertion.serialize()));

    verify(replayService)
        .consume(eq(CLIENT_ID), eq("assertion-id"), any(Instant.class));
  }

  @Test
  void supportsRegisteredP256KeysAndExplicitClientAssertionType() throws Exception {
    ECKey ecKey = new ECKeyGenerator(Curve.P_256).keyID("ec-key").generate();
    client.setTokenEndpointAuthSigningAlg("ES256");
    client.setClientJwks(new JWKSet(ecKey.toPublicJWK()).toString());
    SignedJWT assertion =
        assertion(
            ecKey,
            JWSAlgorithm.ES256,
            "ec-key",
            null,
            header -> header.type(new JOSEObjectType("client-authentication+jwt")));

    assertSame(client, authenticate(assertion.serialize()));
  }

  @Test
  void supportsRegisteredRsaPssAssertions() throws Exception {
    client.setTokenEndpointAuthSigningAlg("PS256");
    SignedJWT assertion =
        assertion(signingKey, JWSAlgorithm.PS256, "registered-key", null, null);

    assertSame(client, authenticate(assertion.serialize()));
  }

  @Test
  void acceptsTheOidcRecommendedTokenEndpointAsTheSingleAudience() throws Exception {
    SignedJWT assertion =
        assertion(
            signingKey,
            JWSAlgorithm.RS256,
            "registered-key",
            claims -> claims.audience(ISSUER + Constants.AuthServer.TOKEN),
            null);

    assertSame(client, authenticate(assertion.serialize()));
  }

  @Test
  void acceptsRfc9126PushedAuthorizationEndpointAudienceOnlyForParAuthentication()
      throws Exception {
    SignedJWT assertion =
        assertion(
            signingKey,
            JWSAlgorithm.RS256,
            "registered-key",
            claims ->
                claims.audience(ISSUER + Constants.AuthServer.PUSHED_AUTHORIZATION_REQUEST),
            null);

    assertSame(
        client,
        service.authenticatePushedAuthorization(
            null,
            CLIENT_ID,
            null,
            ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
            assertion.serialize()));
    assertThrows(OAuthClientAuthException.class, () -> authenticate(assertion.serialize()));
  }

  @Test
  void onlyTheRegisteredAuthenticationMethodCanBeUsed() throws Exception {
    String valid = assertion(signingKey, JWSAlgorithm.RS256, "registered-key", null, null).serialize();
    assertInvalid(null, CLIENT_ID, "secret", null, null);
    assertInvalid(basic(CLIENT_ID + ":secret"), null, null, null, null);
    assertInvalid(null, CLIENT_ID, null, null, valid);
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, null);
    assertInvalid(null, CLIENT_ID, null, "urn:wrong", valid);
  }

  @Test
  void basicAndPostMethodsRequireTheirOwnRegisteredTransport() {
    client.setTokenEndpointAuthMethod("client_secret_basic");
    client.setClientSecretHash("secret-hash");
    when(passwordEncoder.matches("secret", "secret-hash")).thenReturn(true);
    assertSame(client, service.authenticate(basic(CLIENT_ID + ":secret"), null, null, null, null));
    assertInvalid(null, CLIENT_ID, "secret", null, null);

    client.setTokenEndpointAuthMethod("client_secret_post");
    assertSame(client, service.authenticate(null, CLIENT_ID, "secret", null, null));
    assertInvalid(basic(CLIENT_ID + ":secret"), null, null, null, null);
    assertInvalid(null, CLIENT_ID, "secret", "urn:wrong", null);
  }

  @Test
  void internalBasicApisUseTheSameRegisteredSecretValidation() {
    client.setTokenEndpointAuthMethod("client_secret_basic");
    client.setClientSecretHash("secret-hash");
    when(passwordEncoder.matches("secret", "secret-hash")).thenReturn(true);

    assertSame(client, service.authenticateBasicCredentials(CLIENT_ID, "secret"));
    assertThrows(
        OAuthClientAuthException.class,
        () -> service.authenticateBasicCredentials(CLIENT_ID, "wrong"));

    client.setTokenEndpointAuthMethod("client_secret_post");
    assertThrows(
        OAuthClientAuthException.class,
        () -> service.authenticateBasicCredentials(CLIENT_ID, "secret"));
    assertThrows(
        OAuthClientAuthException.class,
        () -> service.authenticateBasicCredentials("unknown-client", "secret"));
  }

  @Test
  void verifiedSecretCacheSkipsArgon2OnlyForTheSameSecretAndStoredHash() {
    var cachedService =
        new ClientAuthenticationService(
            clients,
            passwordEncoder,
            jwtService,
            replayService,
            new ClientIdMetadataDocumentPolicy(new es.construk.authserver.config.OidcProperties()),
            new ClientSecretVerificationGate(1),
            new VerifiedClientSecretCache(java.time.Duration.ofMinutes(5), 10),
            rateLimit);
    client.setTokenEndpointAuthMethod("client_secret_basic");
    client.setClientSecretHash("secret-hash");
    when(passwordEncoder.matches("secret", "secret-hash")).thenReturn(true);

    assertSame(
        client, cachedService.authenticate(basic(CLIENT_ID + ":secret"), null, null, null, null));
    assertSame(
        client, cachedService.authenticate(basic(CLIENT_ID + ":secret"), null, null, null, null));
    assertSame(client, cachedService.authenticateBasicCredentials(CLIENT_ID, "secret"));
    verify(passwordEncoder, times(1)).matches("secret", "secret-hash");
    // Cached or not, every token-endpoint authentication is still charged to the client's limit.
    verify(rateLimit, times(2)).chargeAuthenticatedClient(client);

    // A wrong secret is never cached: it pays Argon2 every time and keeps failing.
    assertThrows(
        OAuthClientAuthException.class,
        () -> cachedService.authenticateBasicCredentials(CLIENT_ID, "wrong"));
    assertThrows(
        OAuthClientAuthException.class,
        () -> cachedService.authenticateBasicCredentials(CLIENT_ID, "wrong"));
    verify(passwordEncoder, times(2)).matches("wrong", "secret-hash");

    // Rotation changes the stored hash: the old secret is checked again and rejected.
    client.setClientSecretHash("rotated-hash");
    assertThrows(
        OAuthClientAuthException.class,
        () -> cachedService.authenticateBasicCredentials(CLIENT_ID, "secret"));
    verify(passwordEncoder).matches("secret", "rotated-hash");

    // The registered method and confidentiality are still enforced before the cache.
    client.setClientSecretHash("secret-hash");
    client.setTokenEndpointAuthMethod("client_secret_post");
    assertThrows(
        OAuthClientAuthException.class,
        () -> cachedService.authenticate(basic(CLIENT_ID + ":secret"), null, null, null, null));
    client.setTokenEndpointAuthMethod("client_secret_basic");
    client.setConfidential(false);
    assertThrows(
        OAuthClientAuthException.class,
        () -> cachedService.authenticateBasicCredentials(CLIENT_ID, "secret"));
  }

  @Test
  void concurrentParAndBasicRequestsShareTheSecretVerificationLimit() throws Exception {
    client.setTokenEndpointAuthMethod("client_secret_basic");
    client.setClientSecretHash("secret-hash");
    CountDownLatch verificationStarted = new CountDownLatch(1);
    CountDownLatch releaseVerification = new CountDownLatch(1);
    when(passwordEncoder.matches("par-wrong-secret", "secret-hash"))
        .thenAnswer(
            invocation -> {
              verificationStarted.countDown();
              assertTrue(releaseVerification.await(5, TimeUnit.SECONDS));
              return false;
            });

    var executor = Executors.newSingleThreadExecutor();
    try {
      var parAttempt =
          executor.submit(
              () ->
                  service.authenticatePushedAuthorization(
                      basic(CLIENT_ID + ":par-wrong-secret"), null, null, null, null));
      assertTrue(verificationStarted.await(5, TimeUnit.SECONDS));

      // While the only permit is taken, the second caller is told to retry: it is not a bad
      // credential, so the secret is not even compared.
      assertThrows(
          ClientAuthenticationService.ClientAuthenticationBusyException.class,
          () -> service.authenticateBasicCredentials(CLIENT_ID, "basic-wrong-secret"));
      verify(passwordEncoder, times(1)).matches("par-wrong-secret", "secret-hash");

      releaseVerification.countDown();
      ExecutionException failedPar =
          assertThrows(ExecutionException.class, () -> parAttempt.get(120, TimeUnit.SECONDS));
      assertInstanceOf(OAuthClientAuthException.class, failedPar.getCause());

      assertThrows(
          OAuthClientAuthException.class,
          () -> service.authenticateBasicCredentials(CLIENT_ID, "basic-wrong-secret"));
      verify(passwordEncoder).matches("basic-wrong-secret", "secret-hash");
    } finally {
      releaseVerification.countDown();
      executor.shutdownNow();
    }
  }

  @Test
  void rejectsMalformedBasicCredentialsAndConflictingClientIdentifiers() {
    for (String authorization :
        List.of(
            "Bearer token",
            "Basic " + "x".repeat(2_043),
            "Basic %%%",
            basic("missing-separator"),
            basic(":secret"),
            basic("%ZZ:secret"),
            basic("   :secret"),
            basic("client:" + "x".repeat(257)),
            basic("c".repeat(101) + ":secret"))) {
      assertInvalid(authorization, null, null, null, null);
    }
    assertInvalid(basic(CLIENT_ID + ":secret"), "another-client", null, null, null);
    assertInvalid(null, "c".repeat(101), null, null, null);
    assertInvalid(null, "missing-client", null, null, null);
    assertInvalid(null, null, null, null, null);
    assertInvalid(null, " ", null, null, null);
  }

  @Test
  void supportsLegacyMethodDefaultsAndRejectsUnknownRegisteredMethods() {
    client.setTokenEndpointAuthMethod(null);
    client.setClientSecretHash("secret-hash");
    when(passwordEncoder.matches("secret", "secret-hash")).thenReturn(true);
    assertSame(client, service.authenticate(basic(CLIENT_ID + ":secret"), null, null, null, null));

    client.setConfidential(false);
    client.setClientSecretHash(null);
    assertSame(client, service.authenticate(null, CLIENT_ID, null, null, null));

    client.setTokenEndpointAuthMethod("unsupported_method");
    assertInvalid(null, CLIENT_ID, null, null, null);
  }

  @Test
  void rejectsInvalidSecretsAndAssertionsForPasswordMethods() {
    client.setTokenEndpointAuthMethod("client_secret_post");
    client.setClientSecretHash("secret-hash");
    assertInvalid(null, CLIENT_ID, null, null, null);
    assertInvalid(null, CLIENT_ID, " ", null, null);
    assertInvalid(null, CLIENT_ID, "s".repeat(257), null, null);
    assertInvalid(null, CLIENT_ID, "wrong", null, null);
    assertInvalid(
        null,
        CLIENT_ID,
        "secret",
        ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        "assertion");
    assertInvalid(basic(CLIENT_ID + ":secret"), null, null, null, null);

    client.setClientSecretHash(null);
    assertInvalid(null, CLIENT_ID, "secret", null, null);
    client.setClientSecretHash("secret-hash");
    client.setConfidential(false);
    assertInvalid(null, CLIENT_ID, "secret", null, null);
  }

  @Test
  void publicClientsUsingNoneRejectCredentialsAndAssertions() {
    client.setConfidential(false);
    client.setTokenEndpointAuthMethod("none");
    client.setClientSecretHash(null);
    assertSame(client, service.authenticate(null, CLIENT_ID, null, null, null));
    assertInvalid(null, CLIENT_ID, null, "urn:unexpected", null);
    assertInvalid(null, CLIENT_ID, null, null, "unexpected assertion");
    assertInvalid(null, CLIENT_ID, "secret", null, null);
    assertInvalid(basic(CLIENT_ID + ":secret"), null, null, null, null);

    client.setConfidential(true);
    assertInvalid(null, CLIENT_ID, null, null, null);
  }

  @Test
  void requiresExactIssuerAudienceClientIdentityExpirationAndUniqueJti() throws Exception {
    assertInvalidAssertion(claims -> claims.issuer("another-client"));
    assertInvalidAssertion(claims -> claims.subject("another-client"));
    assertInvalidAssertion(
        claims -> claims.audience(List.of(ISSUER, "https://another-audience.test")));
    assertInvalidAssertion(claims -> claims.audience("https://wrong-issuer.test"));
    assertInvalidAssertion(claims -> claims.expirationTime(null));
    assertInvalidAssertion(claims -> claims.jwtID(null));
    assertInvalidAssertion(claims -> claims.jwtID("bad\nvalue"));
    assertInvalidAssertion(
        claims -> claims.expirationTime(Date.from(Instant.now().plusSeconds(600))));
    assertInvalidAssertion(
        claims -> claims.issueTime(Date.from(Instant.now().minusSeconds(600))));
    assertInvalidAssertion(
        claims -> claims.notBeforeTime(Date.from(Instant.now().plusSeconds(60))));
    assertInvalidAssertion(claims -> claims.audience((List<String>) null));
    assertInvalidAssertion(claims -> claims.jwtID("j".repeat(129)));
    assertInvalidAssertion(
        claims -> claims.expirationTime(Date.from(Instant.now().minusSeconds(60))));
    assertInvalidAssertion(
        claims -> claims.issueTime(Date.from(Instant.now().plusSeconds(60))));
    assertInvalidAssertion(
        claims -> {
          claims.issueTime(Date.from(Instant.now().plusSeconds(60)));
          claims.expirationTime(Date.from(Instant.now().plusSeconds(30)));
        });
    assertInvalidAssertion(
        claims -> {
          claims.issueTime(Date.from(Instant.now().minusSeconds(30)));
          claims.expirationTime(Date.from(Instant.now().plusSeconds(301)));
        });
    assertInvalidAssertion(
        claims -> claims.notBeforeTime(Date.from(Instant.now().plusSeconds(120))));

    SignedJWT optionalTimes =
        assertion(
            signingKey,
            JWSAlgorithm.RS256,
            "registered-key",
            claims -> claims.issueTime(null),
            null);
    assertSame(client, authenticate(optionalTimes.serialize()));
    SignedJWT withinClockSkew =
        assertion(
            signingKey,
            JWSAlgorithm.RS256,
            "registered-key",
            claims -> {
              claims.issueTime(null);
              claims.expirationTime(Date.from(Instant.now().minusSeconds(5)));
            },
            null);
    assertSame(client, authenticate(withinClockSkew.serialize()));
    SignedJWT withValidNotBefore =
        assertion(
            signingKey,
            JWSAlgorithm.RS256,
            "registered-key",
            claims -> claims.notBeforeTime(Date.from(Instant.now().minusSeconds(5))),
            header -> header.type(new JOSEObjectType("JWT")));
    assertSame(client, authenticate(withValidNotBefore.serialize()));
  }

  @Test
  void acceptsExplicitSigningUseAlgorithmAndVerifyOperation() throws Exception {
    RSAKey verificationKey =
        new RSAKey.Builder(signingKey)
            .keyUse(KeyUse.SIGNATURE)
            .keyOperations(Set.of(KeyOperation.VERIFY))
            .algorithm(JWSAlgorithm.RS256)
            .build();
    client.setClientJwks(new JWKSet(verificationKey.toPublicJWK()).toString());

    SignedJWT assertion =
        assertion(signingKey, JWSAlgorithm.RS256, "registered-key", null, null);

    assertSame(client, authenticate(assertion.serialize()));
  }

  @Test
  void rejectsMalformedAssertionsAndInvalidLocalKeyConfiguration() throws Exception {
    String valid = assertion(signingKey, JWSAlgorithm.RS256, "registered-key", null, null).serialize();
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, null);
    assertInvalid(
        null,
        CLIENT_ID,
        null,
        ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        "not.a.jwt");
    assertInvalid(
        null,
        CLIENT_ID,
        null,
        ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        "x".repeat(8_193));

    client.setConfidential(false);
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setConfidential(true);
    client.setClientSecretHash("stored-secret-hash");
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setClientSecretHash(null);
    client.setClientJwks(null);
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setClientJwks(new JWKSet(signingKey.toPublicJWK()).toString());
    client.setTokenEndpointAuthSigningAlg(null);
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setTokenEndpointAuthSigningAlg("HS256");
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setTokenEndpointAuthSigningAlg("RS256");
    client.setClientJwks("not-json");
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);

    client.setClientJwks("{\"keys\":[" + signingKey.toJSONString() + "]}");
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setClientJwks(jwksWithRegisteredKeyField("use", "\"enc\""));
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setClientJwks(jwksWithRegisteredKeyField("key_ops", "[\"encrypt\"]"));
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
    client.setClientJwks(jwksWithRegisteredKeyField("alg", "\"PS256\""));
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);

    ECKey p384 = new ECKeyGenerator(Curve.P_384).keyID("registered-key").generate();
    client.setClientJwks(new JWKSet(p384.toPublicJWK()).toString());
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE, valid);
  }

  @Test
  void rejectsInvalidAssertionHeadersBeforeSelectingAKey() throws Exception {
    assertInvalidAssertionHeader(null, null);
    assertInvalidAssertionHeader("k".repeat(129), null);
    assertInvalidAssertionHeader(
        "registered-key",
        header -> header.jwkURL(URI.create("https://attacker.test/keys")));
  }

  @Test
  void rejectsUnknownKeysAlgorithmSignatureAndRemoteKeyHints() throws Exception {
    SignedJWT unknownKey = assertion(signingKey, JWSAlgorithm.RS256, "unknown", null, null);
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        unknownKey.serialize());

    RSAKey otherKey = new RSAKeyGenerator(2048).keyID("registered-key").generate();
    SignedJWT wrongSignature = assertion(otherKey, JWSAlgorithm.RS256, "registered-key", null, null);
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        wrongSignature.serialize());

    SignedJWT wrongType = assertion(
        signingKey, JWSAlgorithm.RS256, "registered-key", null,
        header -> header.type(new JOSEObjectType("application/jwt")));
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        wrongType.serialize());

    SignedJWT embeddedJwk = assertion(
        signingKey, JWSAlgorithm.RS256, "registered-key", null,
        header -> header.jwk(signingKey.toPublicJWK()));
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        embeddedJwk.serialize());

    client.setTokenEndpointAuthSigningAlg("PS256");
    assertInvalid(null, CLIENT_ID, null,
        ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        assertion(signingKey, JWSAlgorithm.RS256, "registered-key", null, null).serialize());
  }

  @Test
  void assertionReplayIsRejectedByTheSharedReplayStore() throws Exception {
    doThrow(new OAuthClientAuthException())
        .when(replayService)
        .consume(eq(CLIENT_ID), eq("assertion-id"), any(Instant.class));
    String assertion = assertion(signingKey, JWSAlgorithm.RS256, "registered-key", null, null).serialize();
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        assertion);
  }

  private void assertInvalidAssertion(
      Consumer<JWTClaimsSet.Builder> claimsCustomizer)
      throws Exception {
    SignedJWT jwt =
        assertion(signingKey, JWSAlgorithm.RS256, signingKey.getKeyID(), claimsCustomizer, null);
    assertInvalid(null, CLIENT_ID, null, ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        jwt.serialize());
  }

  private void assertInvalidAssertionHeader(
      String kid, Consumer<JWSHeader.Builder> headerCustomizer) throws Exception {
    SignedJWT jwt = assertion(signingKey, JWSAlgorithm.RS256, kid, null, headerCustomizer);
    assertInvalid(
        null,
        CLIENT_ID,
        null,
        ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        jwt.serialize());
  }

  private String jwksWithRegisteredKeyField(String field, String jsonValue) {
    return new JWKSet(signingKey.toPublicJWK())
        .toString()
        .replace(
            "\"kid\":\"registered-key\"",
            "\"kid\":\"registered-key\",\"" + field + "\":" + jsonValue);
  }

  private SignedJWT assertion(
      JWK key,
      JWSAlgorithm algorithm,
      String kid,
      Consumer<JWTClaimsSet.Builder> claimsCustomizer,
      Consumer<JWSHeader.Builder> headerCustomizer)
      throws Exception {
    Instant now = Instant.now();
    JWTClaimsSet.Builder claims =
        new JWTClaimsSet.Builder()
            .issuer(CLIENT_ID)
            .subject(CLIENT_ID)
            .audience(ISSUER)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(120)))
            .jwtID("assertion-id");
    if (claimsCustomizer != null) claimsCustomizer.accept(claims);
    JWSHeader.Builder header = new JWSHeader.Builder(algorithm).keyID(kid);
    if (headerCustomizer != null) headerCustomizer.accept(header);
    SignedJWT jwt = new SignedJWT(header.build(), claims.build());
    JWSSigner signer =
        key instanceof RSAKey rsa
            ? new RSASSASigner(rsa.toRSAPrivateKey())
            : new ECDSASigner(((ECKey) key).toECPrivateKey());
    jwt.sign(signer);
    return jwt;
  }

  private Client authenticate(String assertion) {
    return service.authenticate(
        null,
        CLIENT_ID,
        null,
        ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE,
        assertion);
  }

  private void assertInvalid(
      String authorization,
      String clientId,
      String secret,
      String assertionType,
      String assertion) {
    assertThrows(
        OAuthClientAuthException.class,
        () -> service.authenticate(authorization, clientId, secret, assertionType, assertion));
  }

  private static String basic(String value) {
    return "Basic "
        + Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
  }
}
