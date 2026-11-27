package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.util.AuthorizeRequests;
import es.construk.authserver.web.PreAuthContext;
import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.exception.OAuthPayloadTooLargeException;
import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.jpa.entity.Client;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;

class PushedAuthorizationRequestServiceTest {
  @Test
  void requiredPolicyValidatesAClientRequestBeforeReturningAnInvalidRequestRedirect() {
    var policy = new PushedAuthorizationProperties();
    policy.setRequirePushedAuthorizationRequests(true);
    var authorization = mock(AuthorizationService.class);
    when(authorization.validateAuthorizeParams(any(AuthorizeRequest.class))).thenReturn(null);
    var service =
        new PushedAuthorizationRequestService(
            mock(JdbcTemplate.class),
            mock(ClientAuthenticationService.class),
            authorization,
            policy,
            mock(es.construk.authserver.jpa.repository.ClientRepository.class));
    var request = authorizeRequest();

    var error =
        assertThrows(
            OAuthRedirectException.class, () -> service.authorizationRequest(request));

    assertEquals("invalid_request", error.getCode());
    assertEquals("https://client.test/cb", error.getRedirectUri());
    assertEquals("state-value", error.getState());
    verify(authorization).validateAuthorizeParams(any(AuthorizeRequest.class));
  }

  @Test
  void parContinuationRetainsTheValidatedClaimsRequestAndRejectsOverrides() {
    var policy = new PushedAuthorizationProperties();
    policy.setRequirePushedAuthorizationRequests(true);
    var service =
        new PushedAuthorizationRequestService(
            mock(JdbcTemplate.class),
            mock(ClientAuthenticationService.class),
            mock(AuthorizationService.class),
            policy,
            mock(es.construk.authserver.jpa.repository.ClientRepository.class));
    String claims = "{\"id_token\":{\"name\":null}}";
    var initial = authorizeRequest();
    initial.addParameter("claims", claims);
    var savedRequest = AuthorizeRequests.from(initial.getParameterMap());
    var session = new MockHttpSession();
    var flow = PreAuthContext.start(session, savedRequest, "user");

    var continuation = authorizeRequest();
    continuation.setSession(session);
    continuation.addParameter("claims", claims);
    continuation.addParameter("transaction_id", flow.getTransactionId());

    assertEquals(savedRequest, service.authorizationRequest(continuation));

    continuation.setParameter("claims", "{\"id_token\":{\"email\":null}}");
    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.authorizationRequest(continuation))
            .getCode());
  }

  @Test
  void malformedMaxAgeIsAnOauthErrorRatherThanAnUncontrolledNumberException() {
    var service =
        new PushedAuthorizationRequestService(
            mock(JdbcTemplate.class),
            mock(ClientAuthenticationService.class),
            mock(AuthorizationService.class),
            new PushedAuthorizationProperties(),
            mock(es.construk.authserver.jpa.repository.ClientRepository.class));
    var request = authorizeRequest();
    request.addParameter("max_age", "not-a-number");

    var error = assertThrows(OAuthJsonException.class, () -> service.authorizationRequest(request));

    assertEquals("invalid_request", error.getCode());
  }

  @Test
  void pushedRequestEnforcesBodyQueryAndSingleValuedFormParameters() {
    var service = service(mock(JdbcTemplate.class), mock(ClientAuthenticationService.class));

    var query = pushedRequest();
    query.setQueryString("state=outside-the-body");
    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.push(query)).getCode());

    var oversizedLength = pushedRequest();
    oversizedLength.setContent("x".repeat(16_385).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    assertThrows(OAuthPayloadTooLargeException.class, () -> service.push(oversizedLength));

    var oversizedEncodedBody = pushedRequest();
    oversizedEncodedBody.addParameter("state", "x".repeat(16_385));
    assertThrows(OAuthPayloadTooLargeException.class, () -> service.push(oversizedEncodedBody));

    var duplicate = pushedRequest();
    duplicate.addParameter("state", "duplicate");
    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.push(duplicate)).getCode());

    var blankQuery = pushedRequest();
    blankQuery.setQueryString(" ");
    assertTrue(service.push(blankQuery).requestUri().startsWith("urn:ietf:params:oauth:request_uri:"));
  }

  @Test
  void pushedRequestRequiresClientIdRejectsRequestUriAndBindsAuthenticatedClient() {
    var jdbc = mock(JdbcTemplate.class);
    var clientAuthentication = mock(ClientAuthenticationService.class);
    var service = service(jdbc, clientAuthentication);

    var missingClient = pushedRequest();
    missingClient.removeParameter("client_id");
    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.push(missingClient)).getCode());

    var blankClient = pushedRequest();
    blankClient.setParameter("client_id", " ");
    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.push(blankClient)).getCode());

    var nestedRequestUri = pushedRequest();
    nestedRequestUri.addParameter("request_uri", "urn:external");
    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.push(nestedRequestUri)).getCode());

    var authenticatedAsOther = pushedRequest();
    when(clientAuthentication.authenticatePushedAuthorization(any(), any(), any(), any(), any()))
        .thenReturn(new Client("different-client"));
    assertThrows(OAuthClientAuthException.class, () -> service.push(authenticatedAsOther));
  }

  @Test
  void pushedRequestCreatesRandomUrnAndStoresValidatedAuthorizationParameters() {
    var jdbc = mock(JdbcTemplate.class);
    var clientAuthentication = mock(ClientAuthenticationService.class);
    when(clientAuthentication.authenticatePushedAuthorization(any(), any(), any(), any(), any()))
        .thenReturn(new Client("client"));
    var authorization = mock(AuthorizationService.class);
    when(authorization.validateAuthorizeParams(any(AuthorizeRequest.class))).thenReturn(null);
    var service =
        new PushedAuthorizationRequestService(
            jdbc, clientAuthentication, authorization, new PushedAuthorizationProperties(),
            mock(es.construk.authserver.jpa.repository.ClientRepository.class));

    var pushed = service.push(pushedRequest());

    assertTrue(
        pushed.requestUri().matches("urn:ietf:params:oauth:request_uri:[A-Za-z0-9_-]{43}"));
    assertEquals(90, pushed.expiresIn());
    verify(jdbc)
        .update(
            org.mockito.ArgumentMatchers.contains("INSERT INTO oidc_pushed_authorization_request"),
            any(Object[].class));
    verify(authorization).validateAuthorizeParams(any(AuthorizeRequest.class));
  }

  @Test
  void authorizationRejectsMalformedParUrnsBeforeDatabaseLookup() {
    var jdbc = mock(JdbcTemplate.class);
    var service = service(jdbc, mock(ClientAuthenticationService.class));
    var request = authorizeRequest();
    request.setParameter("request_uri", "urn:ietf:params:oauth:request_uri:not-valid");

    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.authorizationRequest(request))
            .getCode());
    org.mockito.Mockito.verifyNoInteractions(jdbc);
  }

  @Test
  void consumeRejectsLostAtomicClaimAndStoredClientMismatch() throws Exception {
    var requestUri = "urn:ietf:params:oauth:request_uri:" + "a".repeat(43);
    var jdbc = mock(JdbcTemplate.class);
    stubStoredRequest(jdbc, "client", "client_id=client\n", 0);
    var service = service(jdbc, mock(ClientAuthenticationService.class));

    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.consume(requestUri, "client"))
            .getCode());

    stubStoredRequest(jdbc, "client", "client_id=another-client\n", 1);
    assertEquals(
        "invalid_request",
        assertThrows(OAuthJsonException.class, () -> service.consume(requestUri, "client"))
            .getCode());
  }

  @SuppressWarnings("unchecked")
  private void stubStoredRequest(
      JdbcTemplate jdbc, String clientId, String parameters, int claimedRows) throws Exception {
    when(jdbc.queryForObject(any(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(
            invocation -> {
              RowMapper<Object> rowMapper = invocation.getArgument(1);
              ResultSet resultSet = mock(ResultSet.class);
              when(resultSet.getString("client_id")).thenReturn(clientId);
              when(resultSet.getString("request_parameters")).thenReturn(parameters);
              when(resultSet.getTimestamp("expires_at"))
                  .thenReturn(Timestamp.from(Instant.now().plusSeconds(30)));
              when(resultSet.getTimestamp("consumed_at")).thenReturn(null);
              return rowMapper.mapRow(resultSet, 0);
            });
    when(jdbc.update(any(), any(Object[].class))).thenReturn(claimedRows);
  }

  private PushedAuthorizationRequestService service(
      JdbcTemplate jdbc, ClientAuthenticationService clientAuthentication) {
    var authorization = mock(AuthorizationService.class);
    when(authorization.validateAuthorizeParams(any(AuthorizeRequest.class))).thenReturn(null);
    when(clientAuthentication.authenticatePushedAuthorization(any(), any(), any(), any(), any()))
        .thenReturn(new Client("client"));
    return new PushedAuthorizationRequestService(
        jdbc, clientAuthentication, authorization, new PushedAuthorizationProperties(),
            mock(es.construk.authserver.jpa.repository.ClientRepository.class));
  }

  private MockHttpServletRequest pushedRequest() {
    var request = new MockHttpServletRequest("POST", "/auth-server/par");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("client_id", "client");
    request.addParameter("response_type", "code");
    request.addParameter("redirect_uri", "https://client.test/cb");
    request.addParameter("scope", "openid");
    request.addParameter("state", "state-value");
    return request;
  }

  private MockHttpServletRequest authorizeRequest() {
    var request = new MockHttpServletRequest("GET", "/auth-server/authorize");
    request.setContextPath("/auth-server");
    request.addParameter("client_id", "client");
    request.addParameter("redirect_uri", "https://client.test/cb");
    request.addParameter("response_type", "code");
    request.addParameter("scope", "openid");
    request.addParameter("state", "state-value");
    return request;
  }
}
