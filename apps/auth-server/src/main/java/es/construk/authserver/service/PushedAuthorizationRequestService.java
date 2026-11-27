package es.construk.authserver.service;

import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.exception.OAuthPayloadTooLargeException;
import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.exception.UnsupportedResponseModeException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.util.AuthorizeRequests;
import es.construk.authserver.util.OAuthParameters;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** RFC 9126 PAR storage: opaque, client-bound references consumed once from shared storage. */
@Service
@RequiredArgsConstructor
public class PushedAuthorizationRequestService {
  private static final String REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final Set<String> AUTHORIZATION_PARAMETERS =
      Set.of(
          "client_id",
          "response_type",
          "redirect_uri",
          "scope",
          "state",
          "nonce",
          "code_challenge",
          "code_challenge_method",
          "prompt",
          "max_age",
          "request",
          "request_uri",
          "resource",
          "response_mode",
          "id_token_hint",
          "claims",
          "acr_values");

  private final JdbcTemplate jdbc;
  private final ClientAuthenticationService clientAuthentication;
  private final AuthorizationService authorization;
  private final PushedAuthorizationProperties properties;
  private final es.construk.authserver.jpa.repository.ClientRepository clients;

  public record PushedRequest(String requestUri, int expiresIn) {}

  public PushedRequest push(HttpServletRequest request) {
    if (request.getQueryString() != null && !request.getQueryString().isBlank())
      throw new OAuthJsonException("invalid_request");
    if (request.getContentLengthLong() > properties.getMaxRequestBytes())
      throw new OAuthPayloadTooLargeException();

    Map<String, String[]> input = request.getParameterMap();
    if (encodedSize(input) > properties.getMaxRequestBytes())
      throw new OAuthPayloadTooLargeException();
    if (input.entrySet().stream()
        .anyMatch(
            entry ->
                !"resource".equals(entry.getKey())
                    && (entry.getValue() == null || entry.getValue().length != 1)))
      throw new OAuthJsonException("invalid_request");

    String clientId = OAuthParameters.single(input, "client_id");
    if (clientId == null || clientId.isBlank()) throw new OAuthJsonException("invalid_request");
    if (input.containsKey("request_uri")) throw new OAuthJsonException("invalid_request");

    Client client =
        clientAuthentication.authenticatePushedAuthorization(
            request.getHeader("Authorization"),
            clientId,
            OAuthParameters.single(input, "client_secret"),
            OAuthParameters.single(input, "client_assertion_type"),
            OAuthParameters.single(input, "client_assertion"));

    Map<String, String[]> authorizationParameters = authorizationParameters(input);
    AuthorizeRequest pushed = AuthorizeRequests.from(authorizationParameters);
    if (!client.getClientId().equals(pushed.getClientId()))
      throw new es.construk.authserver.exception.OAuthClientAuthException();
    validatePushedRequest(pushed);

    Instant now = Instant.now();
    Instant expiresAt = now.plusSeconds(properties.getRequestUriLifetimeSeconds());
    String requestUri = REQUEST_URI_PREFIX + randomReference();
    String payload = encode(authorizationParameters);
    jdbc.update(
        "INSERT INTO oidc_pushed_authorization_request"
            + " (id, client_id, request_parameters, created_at, expires_at, consumed_at)"
            + " VALUES (?, ?, ?, ?, ?, NULL)",
        digest(requestUri),
        client.getClientId(),
        payload,
        Timestamp.from(now),
        Timestamp.from(expiresAt));
    return new PushedRequest(requestUri, properties.getRequestUriLifetimeSeconds());
  }

  /** Selects the stored authorization payload without accepting authorization-parameter overrides. */
  @Transactional
  public AuthorizeRequest authorizationRequest(HttpServletRequest request) {
    Map<String, String[]> input = request.getParameterMap();
    String[] requestUris = input.get("request_uri");
    if (requestUris == null) {
      AuthorizeRequest ordinary = AuthorizeRequests.from(input);
      if (input.containsKey("transaction_id")) {
        var flow = es.construk.authserver.web.PreAuthContext.get(request);
        if (flow != null) {
          if (!flow.getReq().equals(ordinary)) throw new OAuthJsonException("invalid_request");
          return flow.getReq();
        }
        // A continuation is single use: replaying a finished transaction in a signed-in session
        // must not mint another code. Without a signed-in user an expired or lost transaction is
        // not an error: it restarts as a fresh login (rejected below when PAR is mandatory).
        var auth = org.springframework.security.core.context.SecurityContextHolder.getContext()
            .getAuthentication();
        var httpSession = request.getSession(false);
        if (es.construk.authserver.web.AuthenticationEvidence.get(httpSession) != null
            || auth != null
                && auth.isAuthenticated()
            && !(auth instanceof org.springframework.security.authentication.AnonymousAuthenticationToken))
          throw new OAuthJsonException("invalid_request");
      }
      if (properties.isRequirePushedAuthorizationRequests() || clientRequiresPar(ordinary)) {
        authorization.validateAuthorizeParams(ordinary);
        throw new OAuthRedirectException(
            "invalid_request", ordinary.getRedirectUri(), ordinary.getState());
      }
      return ordinary;
    }

    if (input.keySet().stream().anyMatch(key -> !Set.of("client_id", "request_uri").contains(key)))
      throw new OAuthJsonException("invalid_request");
    String clientId = OAuthParameters.single(input, "client_id");
    String requestUri = OAuthParameters.single(input, "request_uri");
    if (clientId == null || requestUri == null || !validReference(requestUri))
      throw new OAuthJsonException("invalid_request");
    return consume(requestUri, clientId);
  }

  @Transactional
  public AuthorizeRequest consume(String requestUri, String clientId) {
    String id = digest(requestUri);
    final StoredRequest stored;
    try {
      stored =
          jdbc.queryForObject(
              "SELECT client_id, request_parameters, expires_at, consumed_at"
                  + " FROM oidc_pushed_authorization_request WHERE id = ? FOR UPDATE",
              (result, row) ->
                  new StoredRequest(
                      result.getString("client_id"),
                      result.getString("request_parameters"),
                      result.getTimestamp("expires_at").toInstant(),
                      result.getTimestamp("consumed_at") == null
                          ? null
                          : result.getTimestamp("consumed_at").toInstant()),
              id);
    } catch (EmptyResultDataAccessException ex) {
      throw new OAuthJsonException("invalid_request");
    }

    Instant now = Instant.now();
    if (!stored.clientId().equals(clientId)
        || stored.consumedAt() != null
        || !stored.expiresAt().isAfter(now)) throw new OAuthJsonException("invalid_request");
    int claimed =
        jdbc.update(
            "UPDATE oidc_pushed_authorization_request SET consumed_at = ?"
                + " WHERE id = ? AND consumed_at IS NULL AND expires_at > ?",
            Timestamp.from(now),
            id,
            Timestamp.from(now));
    if (claimed != 1) throw new OAuthJsonException("invalid_request");
    AuthorizeRequest request = decode(stored.parameters());
    if (!clientId.equals(request.getClientId())) throw new OAuthJsonException("invalid_request");
    return request;
  }

  private void validatePushedRequest(AuthorizeRequest request) {
    try {
      authorization.validateAuthorizeParams(request);
    } catch (OAuthRedirectException ex) {
      throw new OAuthJsonException(ex.getCode());
    } catch (UnsupportedResponseModeException ex) {
      throw new OAuthJsonException("invalid_request");
    }
  }

  private String encode(Map<String, String[]> parameters) {
    Properties values = new Properties();
    authorizationParameters(parameters).forEach((name, entries) -> values.setProperty(name, entries[0]));
    java.io.StringWriter writer = new java.io.StringWriter();
    try {
      values.store(writer, null);
      return writer.toString();
    } catch (java.io.IOException ex) {
      throw new IllegalStateException("Unable to persist a validated PAR request", ex);
    }
  }

  private AuthorizeRequest decode(String payload) {
    Properties values = new Properties();
    try {
      values.load(new java.io.StringReader(payload));
    } catch (java.io.IOException ex) {
      throw new IllegalStateException("Stored PAR request is not valid", ex);
    }
    Map<String, String[]> parameters = new LinkedHashMap<>();
    values.stringPropertyNames().forEach(
        key -> parameters.put(key, new String[] {values.getProperty(key)}));
    return AuthorizeRequests.from(parameters);
  }

  private Map<String, String[]> authorizationParameters(Map<String, String[]> input) {
    Map<String, String[]> result = new LinkedHashMap<>();
    input.forEach(
        (name, values) -> {
          if (AUTHORIZATION_PARAMETERS.contains(name)) result.put(name, values.clone());
        });
    return result;
  }

  private long encodedSize(Map<String, String[]> parameters) {
    long size = 0;
    for (Map.Entry<String, String[]> entry : parameters.entrySet()) {
      for (String value : entry.getValue()) {
        if (value == null) continue;
        if (size > 0) size++;
        size += formEncodedBytes(entry.getKey()) + 1L + formEncodedBytes(value);
        if (size > properties.getMaxRequestBytes()) return size;
      }
    }
    return size;
  }

  private int formEncodedBytes(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8).getBytes(StandardCharsets.US_ASCII).length;
  }

  private String randomReference() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private boolean validReference(String value) {
    return value.startsWith(REQUEST_URI_PREFIX)
        && value.substring(REQUEST_URI_PREFIX.length()).matches("[A-Za-z0-9_-]{43}");
  }

  private String digest(String value) {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException("SHA-256 is unavailable", ex);
    }
  }

  private record StoredRequest(
      String clientId, String parameters, Instant expiresAt, Instant consumedAt) {}

  /** Per-client RFC 9126 {@code require_pushed_authorization_requests} (ASVS 10.4.13). */
  private boolean clientRequiresPar(AuthorizeRequest request) {
    String clientId = request.getClientId();
    return clientId != null
        && clients
            .findById(clientId)
            .map(es.construk.authserver.jpa.entity.Client::isRequirePushedAuthorizationRequests)
            .orElse(false);
  }
}
