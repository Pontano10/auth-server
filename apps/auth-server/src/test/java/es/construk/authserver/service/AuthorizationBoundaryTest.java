package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.exception.*;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.*;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.mockito.*;
import org.springframework.security.authentication.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

class AuthorizationBoundaryTest extends AdminServiceFixture {
  @InjectMocks AuthorizationService service;
  @Mock ClientIdMetadataDocumentPolicy clientIdMetadataPolicy;
  AuthorizeRequest request;

  @BeforeEach
  void authorizeFixture() {
    when(clientIdMetadataPolicy.accepts(any())).thenReturn(true);
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setUri("https://client.test/cb");
    client.getRedirectUris().add(redirect);
    for (String name : List.of("openid", "offline_access")) {
      ClientScope scope = new ClientScope();
      scope.setScope(name);
      client.getAllowedScopes().add(scope);
    }
    for (String name : List.of("authorization_code", "refresh_token")) {
      ClientGrantType grant = new ClientGrantType();
      grant.setGrantType(name);
      client.getAllowedGrantTypes().add(grant);
    }
    request = valid();
    when(clients.getReferenceById("client")).thenReturn(client);
    when(users.getReferenceById("user")).thenReturn(user);
    user.setEnabled(true);
    user.setPasswordHash("hash");
  }

  AuthorizeRequest valid() {
    return new AuthorizeRequest(
        "code",
        "client",
        "https://client.test/cb",
        "openid",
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

  void error(String code) {
    assertEquals(
        code,
        assertThrows(OAuthRedirectException.class, () -> service.validateAuthorizeParams(request))
            .getCode());
  }

  @Test
  void rejectsMalformedScopeAndInteractionParameters() {
    request = request.toBuilder().scope(null).build();
    error("invalid_request");
    for (String scope : List.of(" ", "a".repeat(513))) {
      request = valid();
      request = request.toBuilder().scope(scope).build();
      error("invalid_scope");
    }
    request = valid();
    request = request.toBuilder().responseType("token").build();
    error("unsupported_response_type");
    request = valid();
    request = request.toBuilder().prompt("none login").build();
    error("invalid_request");
    for (String prompt : List.of("none", "consent", "login", "login consent", "select_account")) {
      request = valid();
      request = request.toBuilder().prompt(prompt).build();
      service.validateAuthorizeParams(request);
    }
    request = valid();
    request = request.toBuilder().state("s".repeat(129)).build();
    error("invalid_request");
    request = valid();
    request = request.toBuilder().state(null).build();
    request = request.toBuilder().nonce("n".repeat(129)).build();
    error("invalid_request");
    request = valid();
    request = request.toBuilder().nonce(null).build();
    service.validateAuthorizeParams(request);
    request = request.toBuilder().scope("openid offline_access").build();
    service.validateAuthorizeParams(request);
    client.getAllowedGrantTypes().clear();
    error("unauthorized_client");
    assertThrows(OAuthJsonException.class, () -> service.validateGrant(client, "password"));
    for (String id : Arrays.asList(null, " ", "absent"))
      assertThrows(
          OAuthJsonException.class, () -> service.validateRedirect(id, "https://client.test/cb"));
  }

  @Test
  void confidentialPkceIsOptionalButAnIncompleteChallengeIsRejected() {
    client.setConfidential(true);
    client.setRequirePkce(false);
    for (String challenge : Arrays.asList(null, " ")) {
      for (String method : Arrays.asList(null, " ")) {
        request = valid();
        request = request.toBuilder().codeChallenge(challenge).build();
        request = request.toBuilder().codeChallengeMethod(method).build();
        service.validateAuthorizeParams(request);
      }
      request = request.toBuilder().codeChallengeMethod("S256").build();
      error("invalid_request");
    }
    for (String challenge : List.of("short", "!".repeat(43))) {
      request = valid();
      request = request.toBuilder().codeChallenge(challenge).build();
      error("invalid_request");
    }
    request = valid();
    service.validateAuthorizeParams(request);
    client.setRequirePkce(true);
    request = request.toBuilder().codeChallenge(" ").build();
    error("invalid_request");
  }

  @Test
  void codesAreUniqueDigestedAndCarryOnlyTheValidatedRequest() {
    client.setConfidential(true);
    request = request.toBuilder().codeChallenge(null).build();
    request = request.toBuilder().codeChallengeMethod(null).build();
    request = request.toBuilder().nonce(null).build();
    request = request.toBuilder().state(null).build();
    String first = service.issueAuthorizationCode(request, "user");
    request = valid();
    String second = service.issueAuthorizationCode(request, "user");
    assertNotEquals(first, second);
    ArgumentCaptor<AuthCode> captured = ArgumentCaptor.forClass(AuthCode.class);
    verify(codes, times(2)).save(captured.capture());
    AuthCode a = captured.getAllValues().get(0);
    AuthCode b = captured.getAllValues().get(1);
    assertEquals(TokenDigests.digest(first), a.getCode());
    assertFalse(a.isUsed());
    assertEquals("", a.getNonce());
    assertEquals("", a.getState());
    assertEquals("", a.getCodeChallenge());
    assertEquals("nonce", b.getNonce());
    assertEquals("S256", b.getCodeChallengeMethod());
    assertTrue(a.getExpiresAt().isAfter(Instant.now().plusSeconds(100)));
    service.validateGrant(client, "AUTHORIZATION_CODE");
  }

  @Test
  void sessionsRejectDeletedDisabledAndPasswordChangedIdentities() {
    assertThrows(IllegalStateException.class, service::getLoggedUserIdOrThrow);
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken("alice", "pwd"));
    assertThrows(IllegalStateException.class, service::getLoggedUserIdOrThrow);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new AnonymousAuthenticationToken(
                "key", "anonymous", List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS"))));
    assertThrows(IllegalStateException.class, service::getLoggedUserIdOrThrow);
    var snapshot = new SecurityUser(user, List.of());
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken(snapshot, null, List.of()));
    assertEquals("user", service.getLoggedUserIdOrThrow());
    user.setPasswordChangedAt(Instant.now());
    assertThrows(OAuthJsonException.class, service::getLoggedUserIdOrThrow);
    user.setEnabled(false);
    assertThrows(OAuthJsonException.class, service::getLoggedUserIdOrThrow);
    when(users.findById("user")).thenReturn(Optional.empty());
    assertThrows(OAuthJsonException.class, service::getLoggedUserIdOrThrow);
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken("alice", null, List.of()));
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    assertThrows(IllegalStateException.class, service::getLoggedUserIdOrThrow);
    user.setEnabled(true);
    assertEquals("user", service.getLoggedUserIdOrThrow());
    when(users.findByUsername("alice")).thenReturn(Optional.empty());
    assertThrows(IllegalStateException.class, service::getLoggedUserIdOrThrow);
  }
}
