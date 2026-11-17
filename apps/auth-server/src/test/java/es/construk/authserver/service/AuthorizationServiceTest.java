package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.*;
import es.construk.authserver.jpa.repository.*;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AuthorizationServiceTest {
  private final ClientRepository clients = mock(ClientRepository.class);
  private final ConsentService consent = mock(ConsentService.class);
  private final AuthCodeRepository codes = mock(AuthCodeRepository.class);
  private final UserRepository users = mock(UserRepository.class);
  private final PairwiseSubjectService pairwiseSubjects = mock(PairwiseSubjectService.class);
  private final AppBlockService appBlocks = mock(AppBlockService.class);
  private es.construk.authserver.config.OidcProperties oidcProperties;
  private AuthorizationService service;
  private Client client;
  private AuthorizeRequest request;

  @BeforeEach
  void setUp() {
    oidcProperties = new es.construk.authserver.config.OidcProperties();
    service =
        new AuthorizationService(
            clients,
            codes,
            users,
            consent,
            appBlocks,
            pairwiseSubjects,
            new ClientIdMetadataDocumentPolicy(oidcProperties));
    client = new Client("spa");
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setUri("https://client.test/callback");
    client.getRedirectUris().add(redirect);
    for (String scope : new String[] {"openid", "profile", "offline_access"}) {
      ClientScope s = new ClientScope();
      s.setScope(scope);
      client.getAllowedScopes().add(s);
    }
    ClientGrantType grant = new ClientGrantType();
    grant.setGrantType("authorization_code");
    client.getAllowedGrantTypes().add(grant);
    when(clients.findById("spa")).thenReturn(Optional.of(client));
    request =
        new AuthorizeRequest(
            "code",
            "spa",
            "https://client.test/callback",
            "openid profile",
            "state",
            "nonce",
            "a".repeat(43),
            "S256",
            null,
            null,
            null,
            null,
            null,
            null,
            null);
  }

  @Test
  void validRequestPasses() {
    assertDoesNotThrow(() -> service.validateAuthorizeParams(request));
  }

  @Test
  void claimsParameterIsAllowlistedAndDoesNotReplaceCoreClaimsOrRequireBroadScopes() {
    client.getAllowedScopes().add(scope("email"));
    client.setAllowedClaims(Set.of("email", "name"));
    request =
        request.toBuilder()
            .scope("openid profile email")
            .claims("{\"id_token\":{\"email\":null},\"userinfo\":{\"name\":null}}")
            .build();
    assertDoesNotThrow(() -> service.validateAuthorizeParams(request));

    request = request.toBuilder().claims("{\"id_token\":{\"sub\":null}}").build();
    assertDoesNotThrow(() -> service.validateAuthorizeParams(request));

    request =
        request.toBuilder().claims("{\"id_token\":{\"email\":null}}").scope("openid").build();
    assertDoesNotThrow(() -> service.validateAuthorizeParams(request));

    request = request.toBuilder().claims("{\"userinfo\":{\"preferred_username\":null}}").build();
    assertEquals(
        "invalid_request",
        assertThrows(OAuthRedirectException.class, () -> service.validateAuthorizeParams(request))
            .getCode());
  }

  @Test
  void personBlockedInTheClientsAppGetsNoAuthorizationCode() {
    var app = new es.construk.authserver.jpa.entity.App();
    org.springframework.test.util.ReflectionTestUtils.setField(app, "id", 7L);
    client.setApp(app);
    var user = new es.construk.authserver.jpa.entity.User();
    user.setEnabled(true);
    when(clients.getReferenceById("spa")).thenReturn(client);
    when(users.findByUserIdForUpdate("u1")).thenReturn(Optional.of(user));
    when(appBlocks.isBlocked("u1", 7L)).thenReturn(true);

    var ex =
        assertThrows(
            OAuthRedirectException.class,
            () -> service.issueAuthorizationCode(request, "u1", null, null));
    assertEquals("access_denied", ex.getCode());
    verifyNoInteractions(codes);
  }

  private static ClientScope scope(String name) {
    var scope = new ClientScope();
    scope.setScope(name);
    return scope;
  }

  @Test
  void codeStateRequiresTheCurrentSubjectEpochAndConsentReceipt() {
    var code = new es.construk.authserver.jpa.entity.AuthCode();
    var user = new es.construk.authserver.jpa.entity.User();
    user.setUserId("user");
    code.setUser(user);
    code.setClient(client);
    code.setScopes("openid");
    service.validateCodeState(code);
    user.setSecurityEpoch(1);
    assertEquals(
        "invalid_grant",
        assertThrows(OAuthJsonException.class, () -> service.validateCodeState(code)).getCode());
    code.setSecurityEpoch(1);
    code.setBinding(new es.construk.authserver.jpa.entity.OpClientBinding());
    code.setConsentId("receipt");
    assertEquals(
        "invalid_grant",
        assertThrows(OAuthJsonException.class, () -> service.validateCodeState(code)).getCode());
    when(consent.isCurrentReceiptForUpdate("user", "spa", "openid", "receipt")).thenReturn(true);
    service.validateCodeState(code);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {"https://evil.test", "javascript:alert(1)", "https://client.test/Callback"})
  void untrustedRedirectNeverProducesARedirect(String uri) {
    request = request.toBuilder().redirectUri(uri).build();
    assertThrows(OAuthJsonException.class, () -> service.validateAuthorizeParams(request));
  }

  @Test
  void unknownClientNeverProducesARedirect() {
    request = request.toBuilder().clientId("unknown").build();
    assertThrows(OAuthJsonException.class, () -> service.validateAuthorizeParams(request));
  }

  @Test
  void metadataDocumentClientIdRequiresAllowlistedPreRegisteredPublicPkceClient() {
    String clientId = "https://openclaw.example/.well-known/consgest-mcp.json";
    client.setClientId(clientId);
    client.setRequirePkce(true);
    client.setTokenEndpointAuthMethod("none");
    when(clients.findById(clientId)).thenReturn(Optional.of(client));
    request = request.toBuilder().clientId(clientId).build();

    assertThrows(OAuthJsonException.class, () -> service.validateAuthorizeParams(request));
    oidcProperties.setClientIdMetadataDocumentUrls(clientId);
    assertDoesNotThrow(() -> service.validateAuthorizeParams(request));

    client.setConfidential(true);
    assertThrows(OAuthJsonException.class, () -> service.validateAuthorizeParams(request));
  }

  @ParameterizedTest
  @ValueSource(strings = {"notopenid", "openid admin", "openid email", "openid offline_access"})
  void rejectsUnregisteredScopesAndOfflineWithoutRefreshGrant(String scopes) {
    request = request.toBuilder().scope(scopes).build();
    assertEquals(
        "invalid_scope",
        assertThrows(OAuthRedirectException.class, () -> service.validateAuthorizeParams(request))
            .getCode());
  }

  @Test
  void publicClientCannotDisablePkce() {
    request = request.toBuilder().codeChallenge(null).build();
    request = request.toBuilder().codeChallengeMethod(null).build();
    assertThrows(OAuthRedirectException.class, () -> service.validateAuthorizeParams(request));
  }

  @Test
  void plainPkceIsRejected() {
    request = request.toBuilder().codeChallengeMethod("plain").build();
    assertThrows(OAuthRedirectException.class, () -> service.validateAuthorizeParams(request));
  }

  @Test
  void unsupportedResponseCanRedirectOnlyToValidatedClient() {
    request = request.toBuilder().responseType("token").build();
    request = request.toBuilder().redirectUri("https://evil.test").build();
    assertThrows(OAuthJsonException.class, () -> service.validateAuthorizeParams(request));
  }
}
