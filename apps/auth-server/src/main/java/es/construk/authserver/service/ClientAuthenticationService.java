package es.construk.authserver.service;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.Constants;
import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientAuthMethod;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.web.AuthenticationRateLimitFilter;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/** Enforces the single token-endpoint authentication method registered for each client. */
@Service
@RequiredArgsConstructor
public class ClientAuthenticationService {
  public static final String JWT_BEARER_ASSERTION_TYPE =
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
  private static final Duration ASSERTION_MAX_LIFETIME = Duration.ofMinutes(5);
  private static final Duration CLOCK_SKEW = Duration.ofSeconds(30);
  private static final int MAX_ASSERTION_LENGTH = 8_192;
  private static final Set<String> ALLOWED_ASSERTION_HEADERS = Set.of("alg", "kid", "typ");

  private final ClientRepository clients;
  private final PasswordEncoder passwordEncoder;
  private final JwtService jwtService;
  private final ClientAssertionReplayService replayService;
  private final ClientIdMetadataDocumentPolicy clientIdMetadataPolicy;
  private final ClientSecretVerificationGate secretVerificationGate;
  private final VerifiedClientSecretCache verifiedSecrets;
  private final AuthenticationRateLimitFilter rateLimit;

  public Client authenticate(
      String authorization,
      String formClientId,
      String formClientSecret,
      String assertionType,
      String assertion) {
    return authenticate(
        authorization, formClientId, formClientSecret, assertionType, assertion, false);
  }

  /** RFC 9126 allows client assertions addressed to the issuer, token endpoint or PAR endpoint. */
  public Client authenticatePushedAuthorization(
      String authorization,
      String formClientId,
      String formClientSecret,
      String assertionType,
      String assertion) {
    return authenticate(
        authorization, formClientId, formClientSecret, assertionType, assertion, true);
  }

  private Client authenticate(
      String authorization,
      String formClientId,
      String formClientSecret,
      String assertionType,
      String assertion,
      boolean pushedAuthorizationRequest) {
    String requestedId = optional(formClientId);
    String requestedSecret = optional(formClientSecret);
    String basicId = null;
    String basicSecret = null;
    if (authorization != null) {
      String[] credentials = parseBasic(authorization);
      basicId = credentials[0];
      basicSecret = credentials[1];
      if (requestedId != null && !requestedId.equals(basicId)) throw invalidClient();
    }

    String clientId = basicId == null ? requestedId : basicId;
    if (clientId == null || clientId.isBlank() || clientId.length() > 100) throw invalidClient();
    Client client = clients.findById(clientId).orElseThrow(ClientAuthenticationService::invalidClient);
    if (!clientIdMetadataPolicy.accepts(client)) throw invalidClient();
    ClientAuthMethod method = registeredMethod(client);

    Client authenticated = switch (method) {
      case CLIENT_SECRET_BASIC -> {
        rejectAssertion(assertionType, assertion);
        if (authorization == null || requestedSecret != null) throw invalidClient();
        verifySecret(client, basicSecret);
        yield client;
      }
      case CLIENT_SECRET_POST -> {
        rejectAssertion(assertionType, assertion);
        if (authorization != null) throw invalidClient();
        verifySecret(client, requestedSecret);
        yield client;
      }
      case PRIVATE_KEY_JWT -> {
        if (authorization != null || requestedSecret != null) throw invalidClient();
        if (!JWT_BEARER_ASSERTION_TYPE.equals(assertionType)) throw invalidClient();
        verifyAssertion(client, assertion, pushedAuthorizationRequest);
        yield client;
      }
      case NONE -> {
        rejectAssertion(assertionType, assertion);
        if (authorization != null || requestedSecret != null || client.isConfidential())
          throw invalidClient();
        yield client;
      }
    };
    rateLimit.chargeAuthenticatedClient(authenticated);
    return authenticated;
  }

  /** Too many client secrets are being verified at once; the caller should retry shortly. */
  public static final class ClientAuthenticationBusyException extends RuntimeException {
    private static final long serialVersionUID = 1L;
  }

  /** Authenticates the Basic-only legacy API without duplicating the registered-method rules. */
  public Client authenticateBasicCredentials(String clientId, String clientSecret) {
    if (clientId == null || clientId.isBlank() || clientId.length() > 100) throw invalidClient();
    Client client =
        clients.findById(clientId).orElseThrow(ClientAuthenticationService::invalidClient);
    if (registeredMethod(client) != ClientAuthMethod.CLIENT_SECRET_BASIC) throw invalidClient();
    verifySecret(client, clientSecret);
    return client;
  }

  private ClientAuthMethod registeredMethod(Client client) {
    String value = client.getTokenEndpointAuthMethod();
    if (value == null) return client.isConfidential()
        ? ClientAuthMethod.CLIENT_SECRET_BASIC
        : ClientAuthMethod.NONE;
    try {
      return ClientAuthMethod.fromValue(value);
    } catch (IllegalArgumentException ex) {
      throw invalidClient();
    }
  }

  private void verifySecret(Client client, String secret) {
    if (!client.isConfidential()
        || secret == null
        || secret.isBlank()
        || secret.length() > 256
        || client.getClientSecretHash() == null) throw invalidClient();
    String storedHash = client.getClientSecretHash();
    // Same secret already matched this exact stored hash moments ago: skip Argon2 (PERF-01).
    if (verifiedSecrets.contains(client.getClientId(), storedHash, secret)) return;
    // Saturation is not a wrong credential: a client must retry, not discard its secret.
    if (!secretVerificationGate.tryAcquire()) throw new ClientAuthenticationBusyException();
    try {
      if (!passwordEncoder.matches(secret, storedHash)) throw invalidClient();
    } finally {
      secretVerificationGate.release();
    }
    verifiedSecrets.remember(client.getClientId(), storedHash, secret);
  }

  private String[] parseBasic(String authorization) {
    if (authorization.length() > 2_048
        || !authorization.regionMatches(true, 0, "Basic ", 0, 6)) throw invalidClient();
    try {
      String decoded =
          new String(
              Base64.getDecoder().decode(authorization.substring(6).trim()),
              StandardCharsets.UTF_8);
      int separator = decoded.indexOf(':');
      if (separator <= 0) throw invalidClient();
      String clientId = URLDecoder.decode(decoded.substring(0, separator), StandardCharsets.UTF_8);
      String secret = URLDecoder.decode(decoded.substring(separator + 1), StandardCharsets.UTF_8);
      if (clientId.isBlank() || clientId.length() > 100 || secret.length() > 256) throw invalidClient();
      return new String[] {clientId, secret};
    } catch (IllegalArgumentException ex) {
      throw invalidClient();
    }
  }

  private void verifyAssertion(
      Client client, String assertion, boolean pushedAuthorizationRequest) {
    if (!client.isConfidential()
        || client.getClientSecretHash() != null
        || client.getClientJwks() == null
        || assertion == null
        || assertion.length() > MAX_ASSERTION_LENGTH) throw invalidClient();

    final SignedJWT jwt;
    try {
      jwt = SignedJWT.parse(assertion);
    } catch (ParseException ex) {
      throw invalidClient();
    }

    String signingAlgorithm = client.getTokenEndpointAuthSigningAlg();
    if (signingAlgorithm == null || !ClientJwksValidator.supportedAlgorithm(signingAlgorithm))
      throw invalidClient();
    var header = jwt.getHeader();
    if (!signingAlgorithm.equals(header.getAlgorithm().getName())
        || header.getKeyID() == null
        || header.getKeyID().isBlank()
        || header.getKeyID().length() > 128
        || !ALLOWED_ASSERTION_HEADERS.containsAll(header.toJSONObject().keySet()))
      throw invalidClient();
    JOSEObjectType type = header.getType();
    if (type != null
        && !"JWT".equalsIgnoreCase(type.toString())
        && !"client-authentication+jwt".equalsIgnoreCase(type.toString())) throw invalidClient();

    final JWK key;
    try {
      JWKSet registeredKeys = JWKSet.parse(client.getClientJwks());
      key = registeredKeys.getKeyByKeyId(header.getKeyID());
    } catch (ParseException ex) {
      throw invalidClient();
    }
    if (key == null
        || key.isPrivate()
        || (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse()))
        || (key.getKeyOperations() != null
            && !key.getKeyOperations().isEmpty()
            && !key.getKeyOperations().contains(KeyOperation.VERIFY))
        || (key.getAlgorithm() != null && !signingAlgorithm.equals(key.getAlgorithm().getName()))
        || !ClientJwksValidator.compatible(key, signingAlgorithm)) throw invalidClient();

    try {
      boolean validSignature =
          key instanceof RSAKey rsa
              ? jwt.verify(new RSASSAVerifier(rsa.toRSAPublicKey()))
              : key instanceof ECKey ec && jwt.verify(new ECDSAVerifier(ec.toECPublicKey()));
      if (!validSignature) throw invalidClient();
    } catch (Exception ex) {
      if (ex instanceof OAuthClientAuthException authException) throw authException;
      throw invalidClient();
    }

    try {
      validateClaims(client.getClientId(), jwt.getJWTClaimsSet(), pushedAuthorizationRequest);
    } catch (ParseException ex) {
      throw invalidClient();
    }
  }

  private void validateClaims(
      String clientId, JWTClaimsSet claims, boolean pushedAuthorizationRequest) {
    Instant now = Instant.now();
    Date expiration = claims.getExpirationTime();
    Date issuedAt = claims.getIssueTime();
    Date notBefore = claims.getNotBeforeTime();
    String jti = claims.getJWTID();
    List<String> audience = claims.getAudience();
    String issuer = jwtService.getIssuer();
    if (!clientId.equals(claims.getIssuer())
        || !clientId.equals(claims.getSubject())
        || audience == null
        || audience.size() != 1
        || !(issuer.equals(audience.getFirst())
            || (issuer + Constants.AuthServer.TOKEN).equals(audience.getFirst())
            || (pushedAuthorizationRequest
                && (issuer + Constants.AuthServer.PUSHED_AUTHORIZATION_REQUEST)
                    .equals(audience.getFirst())))
        || expiration == null
        || jti == null
        || !jti.matches("[\\x21-\\x7E]{1,128}")) throw invalidClient();

    Instant expiresAt = expiration.toInstant();
    if (!expiresAt.isAfter(now.minus(CLOCK_SKEW))
        || expiresAt.isAfter(now.plus(ASSERTION_MAX_LIFETIME).plus(CLOCK_SKEW))) throw invalidClient();
    if (issuedAt != null) {
      Instant issued = issuedAt.toInstant();
      if (issued.isAfter(now.plus(CLOCK_SKEW))
          || issued.isBefore(now.minus(ASSERTION_MAX_LIFETIME).minus(CLOCK_SKEW))
          || !expiresAt.isAfter(issued)
          || Duration.between(issued, expiresAt).compareTo(ASSERTION_MAX_LIFETIME) > 0)
        throw invalidClient();
    }
    if (notBefore != null) {
      Instant notBeforeInstant = notBefore.toInstant();
      if (notBeforeInstant.isAfter(now.plus(CLOCK_SKEW))
          || !expiresAt.isAfter(notBeforeInstant)) throw invalidClient();
    }
    replayService.consume(clientId, jti, expiresAt.plus(CLOCK_SKEW));
  }

  private void rejectAssertion(String assertionType, String assertion) {
    if (optional(assertionType) != null || optional(assertion) != null) throw invalidClient();
  }

  private static String optional(String value) {
    return value == null || value.isBlank() ? null : value;
  }

  private static OAuthClientAuthException invalidClient() {
    return new OAuthClientAuthException();
  }
}
