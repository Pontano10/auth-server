package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.*;
import es.construk.authserver.jpa.entity.Client;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;

class AdminAppCoverageTest extends AdminServiceFixture {
  @InjectMocks AdminAppService service;

  ClientCreateRequest request(
      Boolean confidential,
      String secret,
      Boolean pkce,
      Boolean mfa,
      String method,
      Long accessTtl,
      Long idTtl,
      Long refreshTtl,
      List<String> redirects,
      List<String> logout,
      List<String> scopes,
      List<String> grants) {
    return request(
        "new-client",
        confidential,
        secret,
        pkce,
        mfa,
        method,
        accessTtl,
        idTtl,
        refreshTtl,
        redirects,
        logout,
        scopes,
        grants);
  }

  ClientCreateRequest request(
      String clientId,
      Boolean confidential,
      String secret,
      Boolean pkce,
      Boolean mfa,
      String method,
      Long accessTtl,
      Long idTtl,
      Long refreshTtl,
      List<String> redirects,
      List<String> logout,
      List<String> scopes,
      List<String> grants) {
    return new ClientCreateRequest(
        clientId,
        Boolean.TRUE.equals(confidential) ? secret : null,
        pkce,
        confidential,
        accessTtl,
        idTtl,
        refreshTtl,
        mfa,
        method,
        redirects,
        logout,
        scopes,
        grants);
  }

  @Test
  void applicationLifecycleAndRoleFilteredListing() {
    assertEquals(
        "NEW", service.createApp(new AppCreateRequest("NEW", " Name ", " description ")).code());
    status(409, () -> service.createApp(new AppCreateRequest("APP", "Name", null)));
    assertNull(service.updateApp("APP", new AppUpdateRequest("Changed", " ")).description());
    assertEquals("APP", service.getApp("APP").code());
    service.deleteApp("APP");
    verify(apps).delete(app);
    status(404, () -> service.getApp("missing"));
    assertTrue(service.listApps().isEmpty());
    when(access.isSuperadmin(any())).thenReturn(true);
    when(apps.findAll()).thenReturn(List.of(app));
    assertEquals(1, service.listApps().size());
    when(access.isSuperadmin(any())).thenReturn(false);
    when(access.isAdmin(any())).thenReturn(true);
    assertTrue(service.listApps().isEmpty());
    when(access.currentUserId(any())).thenReturn("user");
    when(managers.findAppsManagedByUserId("user")).thenReturn(List.of(app));
    assertEquals(1, service.listApps().size());
    assertNull(service.createApp(new AppCreateRequest("ANOTHER", "Name", null)).description());
  }

  @Test
  void pairwiseSubjectPolicyIsConfigurableAndCannotChangeAfterFirstIdentity() {
    var request =
        new ClientCreateRequest(
            "pairwise-client",
            null,
            true,
            false,
            null,
            null,
            null,
            false,
            null,
            List.of("https://rp.example/callback"),
            List.of(),
            List.of("openid"),
            List.of("authorization_code"),
            null,
            null,
            false,
            null,
            null,
            null,
            "PaIrWiSe",
            "https://sector.example/sector.json");

    var response = service.createClient("APP", request);

    assertEquals("pairwise", response.subjectType());
    assertEquals("https://sector.example/sector.json", response.sectorIdentifierUri());
    verify(pairwiseSubjects).validateRegistration(any(Client.class));

    Client stored = clientRepositorySavedClient();
    stored.setSubjectIdentifierIssued(true);
    when(clients.findByClientIdForUpdate("pairwise-client"))
        .thenReturn(Optional.of(stored));
    var update =
        new ClientUpdateRequest(
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            "public",
            null);
    status(409, () -> service.updateClient("pairwise-client", update));
    verify(pairwiseSubjects, times(1)).validateRegistration(stored);
  }

  private Client clientRepositorySavedClient() {
    var captor = org.mockito.ArgumentCaptor.forClass(Client.class);
    verify(entityManager).persist(captor.capture());
    verify(clients, never()).save(any());
    return captor.getValue();
  }

  @Test
  void clientIdIsTrimmedBeforeDuplicateLookupAndInsert() {
    var request =
        request(
            "  new-client  ",
            false,
            null,
            true,
            false,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null);

    var response = service.createClient("APP", request);

    assertEquals("new-client", response.clientId());
    verify(clients).existsById("new-client");
    assertEquals("new-client", clientRepositorySavedClient().getClientId());
  }

  @Test
  void duplicateClientIdWhitespaceAliasConflictsBeforePersist() {
    when(clients.existsById("new-client")).thenReturn(true);

    status(
        409,
        () ->
            service.createClient(
                "APP",
                request(
                    " new-client ",
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null)));

    verify(entityManager, never()).persist(any());
  }

  @Test
  void concurrentDuplicateInsertCannotMergeIntoAnExistingClient() {
    when(clients.existsById("new-client")).thenReturn(false);
    doThrow(new org.springframework.dao.DataIntegrityViolationException("duplicate key"))
        .when(entityManager)
        .flush();

    assertThrows(
        org.springframework.dao.DataIntegrityViolationException.class,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null)));

    verify(entityManager).persist(any(Client.class));
    verify(clients, never()).save(any());
  }

  @Test
  void publicAndConfidentialClientsRetainOnlyAllowedSettings() {
    for (Boolean confidential : Arrays.asList(null, false, true))
      for (Boolean pkce : Arrays.asList(null, false, true)) {
        var r =
            service.createClient(
                "APP",
                request(
                    confidential,
                    "secret",
                    pkce,
                    false,
                    null,
                    null,
                    null,
                    null,
                    Arrays.asList(null, " ", "https://client.test/cb"),
                    Arrays.asList(null, " ", "https://client.test/logout"),
                    Arrays.asList(null, " ", "openid"),
                    Arrays.asList(null, " ", "authorization_code", "refresh_token")));
        assertEquals(
            !Boolean.TRUE.equals(confidential) || Boolean.TRUE.equals(pkce), r.requirePkce());
        assertEquals(900L, r.accessTokenTtl());
        assertEquals(List.of("openid"), r.scopes());
      }
    assertEquals(
        5L,
        service
            .createClient(
                "APP",
                request(false, null, false, true, "EMAIL_CODE", 5L, 6L, 7L, null, null, null, null))
            .accessTokenTtl());
    when(clients.existsById("new-client")).thenReturn(true);
    status(
        409,
        () ->
            service.createClient(
                "APP",
                request(
                    " new-client ",
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null)));
    when(clients.existsById("new-client")).thenReturn(false);
    for (String secret : Arrays.asList(null, " "))
      status(
          400,
          () ->
              service.createClient(
                  "APP",
                  request(
                      true, secret, true, false, null, null, null, null, null, null, null, null)));
  }

  @Test
  void clientCredentialsGrantRequiresConfidentialClientAndIsReturnedByAdminApiModel() {
    var serviceClient =
        service.createClient(
            "APP",
            request(
                true,
                "machine-secret",
                true,
                false,
                null,
                null,
                null,
                null,
                null,
                null,
                List.of("api.read"),
                List.of("client_credentials")));
    assertTrue(serviceClient.confidential());
    assertEquals(List.of("client_credentials"), serviceClient.grantTypes());

    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("api.read"),
                    List.of("client_credentials"))));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    true,
                    "machine-secret",
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("api.read"),
                    List.of("client_credentials", "client_credentials"))));
  }

  @Test
  void rejectsInvalidRegistrationValues() {
    for (int field = 0; field < 3; field++)
      for (long bad : new long[] {0L, 8_000_000L}) {
        long a = field == 0 ? bad : 10L, i = field == 1 ? bad : 10L, r = field == 2 ? bad : 10L;
        status(
            400,
            () ->
                service.createClient(
                    "APP",
                    request(false, null, true, false, null, a, i, r, null, null, null, null)));
      }
    for (String method : List.of("INVALID", "NONE"))
      status(
          400,
          () ->
              service.createClient(
                  "APP",
                  request(false, null, true, true, method, 10L, 10L, 10L, null, null, null, null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    List.of("javascript:alert(1)"),
                    null,
                    null,
                    null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("http://evil.test"),
                    null,
                    null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("bad scope"),
                    null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("password"))));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("openid"),
                    List.of("authorization_code"))));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    List.of("https://client.test"),
                    null,
                    List.of("profile"),
                    List.of("authorization_code"))));
  }

  @Test
  void registersPrivateKeyJwtWithOnlyNormalizedPublicKeys() {
    String submittedKeys = "{\"keys\":[{\"kid\":\"key-1\"}]}";
    String normalizedKeys = "{\"keys\":[{\"kid\":\"key-1\",\"kty\":\"RSA\"}]}";
    when(clientJwksValidator.validateAndNormalize(submittedKeys, "PS256"))
        .thenReturn(normalizedKeys);
    ClientCreateRequest request =
        new ClientCreateRequest(
            "private-client",
            null,
            true,
            true,
            null,
            null,
            null,
            false,
            null,
            List.of("https://client.test/cb"),
            null,
            List.of("openid"),
            List.of("authorization_code"),
            null,
            null,
            false,
            "private_key_jwt",
            "PS256",
            submittedKeys);

    var response = service.createClient("APP", request);

    assertEquals("private_key_jwt", response.tokenEndpointAuthMethod());
    assertEquals("PS256", response.tokenEndpointAuthSigningAlg());
    assertEquals(normalizedKeys, response.clientJwks());
    assertNull(client.getClientSecretHash());
    verify(clientJwksValidator).validateAndNormalize(submittedKeys, "PS256");
  }

  @Test
  void registersExplicitPostAndPublicNoneMethods() {
    var post =
        service.createClient(
            "APP",
            new ClientCreateRequest(
                "post-client",
                "post-secret",
                true,
                true,
                null,
                null,
                null,
                false,
                null,
                List.of("https://client.test/cb"),
                null,
                List.of("openid"),
                List.of("authorization_code"),
                null,
                null,
                false,
                "client_secret_post",
                null,
                null));
    assertEquals("client_secret_post", post.tokenEndpointAuthMethod());

    var publicClient =
        service.createClient(
            "APP",
            new ClientCreateRequest(
                "public-client",
                null,
                true,
                false,
                null,
                null,
                null,
                false,
                null,
                List.of("https://client.test/cb"),
                null,
                List.of("openid"),
                List.of("authorization_code"),
                null,
                null,
                false,
                "none",
                null,
                null));
    assertEquals("none", publicClient.tokenEndpointAuthMethod());
  }

  @Test
  void configuresIdTokenSigningAlgorithmAndClientClaimAllowlist() {
    var request =
        new ClientCreateRequest(
            "claims-client",
            null,
            true,
            false,
            null,
            null,
            null,
            false,
            null,
            List.of("https://client.test/cb"),
            List.of(),
            List.of("openid", "profile", "email"),
            List.of("authorization_code"),
            null,
            null,
            false,
            null,
            null,
            null,
            null,
            null,
            "ES256",
            List.of("email", "name"));

    var created = service.createClient("APP", request);

    assertEquals("ES256", created.idTokenSignedResponseAlg());
    assertEquals(List.of("email", "name"), created.allowedClaims());
    assertEquals("ES256", clientRepositorySavedClient().getIdTokenSignedResponseAlg());

    var updated =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                List.of("openid", "profile"),
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                "RS384",
                List.of()));

    assertEquals("RS384", updated.idTokenSignedResponseAlg());
    assertEquals(List.of(), updated.allowedClaims());
    assertTrue(client.getAllowedClaims().isEmpty(), "an empty list explicitly clears the allowlist");
  }

  @Test
  void rejectsClientIdTokenAlgorithmWhenNoMatchingKeyIsAvailable() {
    when(idTokenSigningAlgorithms.available("ES384")).thenReturn(false);
    var request =
        new ClientCreateRequest(
            "claims-client",
            null,
            true,
            false,
            null,
            null,
            null,
            false,
            null,
            List.of("https://client.test/cb"),
            List.of(),
            List.of("openid"),
            List.of("authorization_code"),
            null,
            null,
            false,
            null,
            null,
            null,
            null,
            null,
            "ES384",
            List.of());

    status(503, () -> service.createClient("APP", request));
    verify(clients, never()).save(any());
  }

  @Test
  void rejectsUnsupportedSigningAlgorithmsDuringRegistration() {
    status(
        400,
        () ->
            service.createClient(
                "APP",
                new ClientCreateRequest(
                    "bad-alg-client",
                    null,
                    true,
                    true,
                    null,
                    null,
                    null,
                    false,
                    null,
                    List.of("https://client.test/cb"),
                    null,
                    List.of("openid"),
                    List.of("authorization_code"),
                    null,
                    null,
                    false,
                    "private_key_jwt",
                    "HS256",
                    "{\"keys\":[]}")));
    verifyNoInteractions(clientJwksValidator);
  }

  @Test
  void updatesPrivateKeyAuthAndRequiresNewCredentialsWhenSwitchingMethods() {
    String submittedKeys = "{\"keys\":[{\"kid\":\"key-1\"}]}";
    String normalizedKeys = "{\"keys\":[{\"kid\":\"key-1\",\"kty\":\"RSA\"}]}";
    when(clientJwksValidator.validateAndNormalize(submittedKeys, "ES256"))
        .thenReturn(normalizedKeys);
    when(clientJwksValidator.validateAndNormalize(normalizedKeys, "ES256"))
        .thenReturn(normalizedKeys);

    var configured =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                null,
                null,
                true,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                "private_key_jwt",
                "ES256",
                submittedKeys));
    assertEquals("private_key_jwt", configured.tokenEndpointAuthMethod());
    assertEquals(normalizedKeys, configured.clientJwks());
    assertNull(client.getClientSecretHash());

    var retained =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null));
    assertEquals("ES256", retained.tokenEndpointAuthSigningAlg());
    assertEquals(normalizedKeys, retained.clientJwks());

    when(clientJwksValidator.validateAndNormalize(null, "ES256"))
        .thenThrow(new IllegalArgumentException("missing keys"));
    status(
        400,
        () ->
            service.updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, null, null, null, null, null, null, null, null, null, null,
                    null, null, null, null, null, " ")));
    assertEquals(normalizedKeys, client.getClientJwks());

    status(
        400,
        () ->
            service.updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, true, null, null, null, null, null, null, null, null, null,
                    null, null, null, "client_secret_basic", null, null)));
    var basic =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                "new-secret", null, true, null, null, null, null, null, null, null, null, null,
                null, null, null, "client_secret_basic", null, null));
    assertEquals("client_secret_basic", basic.tokenEndpointAuthMethod());
    assertEquals("hash:new-secret", client.getClientSecretHash());
    assertNull(client.getClientJwks());

    status(
        400,
        () ->
            service.updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, false, null, null, null, null, null, null, null, null, null,
                    null, null, null, "none", null, "{\"keys\":[]}")));
    var publicClient =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                null, null, false, null, null, null, null, null, null, null, null, null,
                null, null, null, "none", null, null));
    assertEquals("none", publicClient.tokenEndpointAuthMethod());
    assertNull(client.getClientSecretHash());
  }

  @Test
  void preservesBasicForLegacyConfidentialClientsOnPartialUpdate() {
    client.setConfidential(true);
    client.setClientSecretHash("legacy-hash");

    var updated =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                null, null, null, null, null, null, null, null, null, null, null, null));

    assertEquals("client_secret_basic", updated.tokenEndpointAuthMethod());
    assertEquals("RS256", updated.tokenEndpointAuthSigningAlg());
    assertEquals("legacy-hash", client.getClientSecretHash());
  }

  @Test
  void failedAuthenticationUpdateDoesNotPartiallyMutateTheClient() {
    assertNull(client.getTokenEndpointAuthMethod());
    status(
        400,
        () ->
            service.updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, true, null, null, null, null, null, null, null, null, null)));
    assertFalse(client.isConfidential());
    assertNull(client.getTokenEndpointAuthMethod());
  }

  @Test
  void rejectsPrivateKeyJwtWhenASecretIsAlsoSupplied() {
    ClientCreateRequest request =
        new ClientCreateRequest(
            "private-client",
            "must-not-be-stored",
            true,
            true,
            null,
            null,
            null,
            false,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            false,
            "private_key_jwt",
            "RS256",
            "{\"keys\":[]}");
    status(400, () -> service.createClient("APP", request));
    verifyNoInteractions(clientJwksValidator);
  }

  @Test
  void partialClientUpdatesAndDeletion() {
    assertEquals(
        "client",
        service
            .updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, null, null, null, null, null, null, null, null, null, null))
            .clientId());
    var changed =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                "new-secret",
                false,
                true,
                20L,
                30L,
                40L,
                true,
                "EMAIL_CODE",
                List.of("https://client.test"),
                List.of("https://client.test/logout"),
                List.of("openid"),
                List.of("authorization_code")));
    assertTrue(changed.confidential());
    assertFalse(changed.requirePkce());
    assertTrue(changed.requireMfa());
    changed =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                " ", false, false, null, null, null, false, " ", List.of(), List.of(), List.of(),
                List.of()));
    assertFalse(changed.confidential());
    assertTrue(changed.requirePkce());
    assertNull(client.getClientSecretHash());
    status(
        400,
        () ->
            service.updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, true, null, null, null, null, null, null, null, null, null)));
    assertEquals("none", client.getTokenEndpointAuthMethod());
    client.setConfidential(false);
    when(clients.findByApp_Code("APP")).thenReturn(List.of(client));
    assertEquals(1, service.listClients("APP").size());
    assertEquals("APP", service.getClient("client").appCode());
    client.setApp(null);
    assertNull(service.getClient("client").appCode());
    assertNull(
        service
            .updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, null, null, null, null, null, null, null, null, null, null))
            .appCode());
    status(404, () -> service.getClient("missing"));
    status(
        404,
        () ->
            service.updateClient(
                "missing",
                new ClientUpdateRequest(
                    null, null, null, null, null, null, null, null, null, null, null, null)));
    status(404, () -> service.deleteClient("missing"));
    when(clients.existsById("client")).thenReturn(true);
    service.deleteClient("client");
    verify(tokens).deleteAllByClientId("client");
    verify(serviceTokens).deleteAllByClientId("client");
    verify(codes).deleteAllByClientId("client");
    verify(consents).deleteAllByClientId("client");
    verify(bindings).deleteByIdClientId("client");
    verify(clientAttributes).deleteByClientId("client");
    verify(clients).deleteById("client");
  }
}
