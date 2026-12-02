package es.construk.authserver.service;

import es.construk.authserver.exception.AuthorizationCodeReuseException;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.exception.RefreshTokenReuseException;
import es.construk.authserver.jpa.entity.AuthCode;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ServiceAccessToken;
import es.construk.authserver.jpa.entity.Token;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.AuthCodeRepository;
import es.construk.authserver.jpa.repository.ServiceAccessTokenRepository;
import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.util.OAuthParameters;
import es.construk.authserver.util.OAuthScopes;
import es.construk.authserver.util.OidcClaimsRequest;
import es.construk.authserver.util.ResourceIndicators;
import es.construk.authserver.util.TokenDigests;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class TokenService {
  @jakarta.persistence.PersistenceContext private jakarta.persistence.EntityManager entityManager;
  private final TokenPolicy tokenPolicy;
  private final List<AccessTokenClaimsCustomizer> accessTokenCustomizers;

  private static final SecureRandom RANDOM = new SecureRandom();
  private final AuthCodeRepository codeRepo;
  private final TokenRepository tokenRepo;
  private final ServiceAccessTokenRepository serviceTokenRepo;
  private final JwtService jwtService; // firma id_token (Nimbus, etc.)
  private final ClientAuthenticationService clientAuthenticationService;
  private final AuthorizationService authorizationService;
  private final AudienceRepository audienceRepository;
  private final AccountSecurityService accountSecurityService;
  private final GrantLifecycleService grants;
  private final es.construk.authserver.jpa.repository.UserRepository users;
  private final PairwiseSubjectService pairwiseSubjects;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private GroupSelection groupSelection;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private AuditLogService audit;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private DpopProofService dpop;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private OpSessionManager opSessions;

  /** RFC 9449: key the new tokens are bound to, or null for bearer tokens. */
  private String dpopKey(Client client, DpopProofService.Proofs proofs, boolean force) {
    if (dpop == null) {
      if (client.isDpopBoundAccessTokens() || force) throw DpopProofService.invalidProof();
      return null;
    }
    return dpop.bindTokenRequest(client, proofs, force);
  }

  private static String tokenType(String jkt) {
    return jkt == null ? "Bearer" : DpopProofService.TOKEN_TYPE;
  }

  /**
   * OAuth 2.0 client_credentials: creates a client principal with explicitly requested
   * client-authorized scopes and an explicitly assigned resource audience. It never creates a
   * user, authorization grant, refresh token or ID token.
   */
  @Transactional
  public Map<String, Object> issueClientCredentials(
      String authorization,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String requestedScope,
      String resource) {
    return issueClientCredentials(
        authorization,
        clientId,
        clientSecret,
        clientAssertionType,
        clientAssertion,
        requestedScope,
        resource,
        DpopProofService.Proofs.none());
  }

  @Transactional
  public Map<String, Object> issueClientCredentials(
      String authorization,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String requestedScope,
      String resource,
      DpopProofService.Proofs proofs) {
    Client client =
        clientAuthenticationService.authenticate(
            authorization, clientId, clientSecret, clientAssertionType, clientAssertion);
    lockClientPolicy(client);
    if (!client.isConfidential())
      throw new es.construk.authserver.exception.OAuthClientAuthException();
    authorizationService.validateGrant(client, "client_credentials");
    String jkt = dpopKey(client, proofs, false);

    // RFC 6749 allows an omitted scope only when the server has a defined
    // default. This grant has no implicit default: require least-privilege input.
    if (requestedScope == null || !OAuthScopes.isValid(requestedScope))
      throw oauth("invalid_scope");
    Set<String> scopes = OAuthScopes.parse(requestedScope);
    if (scopes.contains("openid")
        || scopes.contains("offline_access")
        || !currentClientScopes(client).containsAll(scopes)) {
      throw oauth("invalid_scope");
    }
    String scope = String.join(" ", scopes);
    String audience = resolveServiceAudience(client, resource);

    Instant now = Instant.now();
    var format = tokenPolicy.format(client);
    long accessTtl = tokenPolicy.lifetimeSeconds(client, format);
    Instant expiresAt = now.plusSeconds(accessTtl);
    String accessToken =
        serviceAccessToken(client, scope, audience, now, expiresAt, format, jkt);

    ServiceAccessToken issued = new ServiceAccessToken();
    issued.setAccessToken(TokenDigests.digest(accessToken));
    issued.setClient(client);
    issued.setScopes(scope);
    issued.setAudience(audience);
    issued.setTokenType(tokenType(jkt));
    issued.setDpopJkt(jkt);
    issued.setCreatedAt(now);
    issued.setExpiresAt(expiresAt);
    issued.setAccessTokenFormat(format);
    serviceTokenRepo.save(issued);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("token_type", tokenType(jkt));
    body.put("expires_in", accessTtl);
    body.put("access_token", accessToken);
    body.put("scope", scope);
    return body;
  }

  public static final String TOKEN_EXCHANGE_GRANT =
      "urn:ietf:params:oauth:grant-type:token-exchange";
  public static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

  /**
   * RFC 8693 profile: the same confidential client that holds a user's access token trades it for
   * a new one aimed at another of its own audiences, with the same or fewer scopes and never a
   * longer life. The new token stays in the original grant's family, so revoking the grant, a
   * password change or a disabled account end it too. No refresh or ID token is issued, and
   * delegation to a different client is outside this profile.
   */
  @Transactional
  public Map<String, Object> exchangeToken(
      String authorization,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String subjectToken,
      String subjectTokenType,
      String requestedTokenType,
      String requestedScope,
      String resource,
      String audienceParameter) {
    return exchangeToken(
        authorization,
        clientId,
        clientSecret,
        clientAssertionType,
        clientAssertion,
        subjectToken,
        subjectTokenType,
        requestedTokenType,
        requestedScope,
        resource,
        audienceParameter,
        DpopProofService.Proofs.none());
  }

  @Transactional
  public Map<String, Object> exchangeToken(
      String authorization,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String subjectToken,
      String subjectTokenType,
      String requestedTokenType,
      String requestedScope,
      String resource,
      String audienceParameter,
      DpopProofService.Proofs proofs) {
    Client client =
        clientAuthenticationService.authenticate(
            authorization, clientId, clientSecret, clientAssertionType, clientAssertion);
    lockClientPolicy(client);
    if (!client.isConfidential())
      throw new es.construk.authserver.exception.OAuthClientAuthException();
    authorizationService.validateGrant(client, TOKEN_EXCHANGE_GRANT);
    OAuthParameters.required(subjectToken);
    if (!ACCESS_TOKEN_TYPE.equals(subjectTokenType)
        || (requestedTokenType != null && !ACCESS_TOKEN_TYPE.equals(requestedTokenType)))
      throw oauth("invalid_request");
    if (resource != null && audienceParameter != null && !resource.equals(audienceParameter))
      throw oauth("invalid_request");
    String target = ResourceIndicators.validate(resource != null ? resource : audienceParameter);
    if (target == null) throw oauth("invalid_target");
    if (!TokenDigests.isToken(subjectToken)) throw oauth("invalid_grant");
    Token subject =
        tokenRepo
            .findByAccessToken(TokenDigests.digest(subjectToken))
            .filter(t -> TokenDigests.matches(subjectToken, t.getAccessToken()))
            .orElseThrow(() -> oauth("invalid_grant"));
    Instant now = Instant.now();
    if (!subject.getClient().getClientId().equals(client.getClientId())
        || subject.isRevoked()
        || subject.isReuseDetected()
        || !subject.getUser().isEnabled()
        || subject.getExpiresAt() == null
        || !subject.getExpiresAt().isAfter(now)
        || !GrantLifecycleService.active(subject, now)) throw oauth("invalid_grant");
    // A DPoP-bound subject token can only be exchanged by the holder of its key (RFC 9449).
    String jkt = dpopKey(client, proofs, subject.getDpopJkt() != null);
    if (subject.getDpopJkt() != null && !subject.getDpopJkt().equals(jkt))
      throw DpopProofService.invalidProof();
    String userId = subject.getUser().getUserId();
    enforceUserSecurity(userId, client.getClientId());
    String subjectClaim = pairwiseSubjects.subjectForIssuance(client, userId);
    if (!audienceRepository.findAudValuesByClientId(client.getClientId()).contains(target))
      throw oauth("invalid_target");

    Set<String> currentScopes = currentClientScopes(client);
    Set<String> available = new java.util.LinkedHashSet<>(OAuthScopes.parse(subject.getScopes()));
    available.remove("openid");
    available.remove("offline_access");
    // A multigrupo client keeps the subject token's active group (P2.22).
    available.removeIf(
        s ->
            !currentScopes.contains(s)
                && !(GroupSelection.selectable(client) && GroupSelection.isSelector(s)));
    Set<String> scopes = available;
    if (requestedScope != null) {
      if (!OAuthScopes.isValid(requestedScope)) throw oauth("invalid_scope");
      scopes = OAuthScopes.parse(requestedScope);
      if (!available.containsAll(scopes)) throw oauth("invalid_scope");
    }
    if (scopes.isEmpty()) throw oauth("invalid_scope");
    String scope = String.join(" ", scopes);
    validateGroupSelectorSubset(subject.getScopes(), scope);

    var format = tokenPolicy.format(client);
    long ttl =
        Math.min(
            tokenPolicy.lifetimeSeconds(client, format),
            java.time.Duration.between(now, subject.getExpiresAt()).getSeconds());
    if (ttl <= 0) throw oauth("invalid_grant");
    Instant expiresAt = now.plusSeconds(ttl);
    String accessToken =
        accessToken(client, userId, subjectClaim, scope, target, now, expiresAt, format, jkt);

    Token issued = new Token();
    issued.setCreatedAt(now);
    issued.setAccessToken(TokenDigests.digest(accessToken));
    issued.setClient(client);
    issued.setUser(subject.getUser());
    issued.setScopes(scope);
    issued.setFamily(subject.getFamily());
    issued.setAccessTokenFormat(format);
    issued.setTokenType(tokenType(jkt));
    issued.setDpopJkt(jkt);
    issued.setExpiresAt(expiresAt);
    issued.setRevoked(false);
    issued.setAudience(target);
    tokenRepo.save(issued);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("access_token", accessToken);
    body.put("issued_token_type", ACCESS_TOKEN_TYPE);
    body.put("token_type", tokenType(jkt));
    body.put("expires_in", ttl);
    body.put("scope", scope);
    return body;
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = AuthorizationCodeReuseException.class)
  public Map<String, Object> exchangeCodeForTokens(
      String authorization,
      String code,
      String redirectUri,
      String clientId,
      String clientSecret,
      String codeVerifier) {
    return exchangeCodeForTokens(
        authorization, code, redirectUri, clientId, clientSecret, null, null, codeVerifier);
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = AuthorizationCodeReuseException.class)
  public Map<String, Object> exchangeCodeForTokens(
      String authorization,
      String code,
      String redirectUri,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String codeVerifier) {
    return exchangeCodeForTokens(
        authorization,
        code,
        redirectUri,
        clientId,
        clientSecret,
        clientAssertionType,
        clientAssertion,
        codeVerifier,
        null);
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = AuthorizationCodeReuseException.class)
  public Map<String, Object> exchangeCodeForTokens(
      String authorization,
      String code,
      String redirectUri,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String codeVerifier,
      String requestedResource) {
    return exchangeCodeForTokens(
        authorization,
        code,
        redirectUri,
        clientId,
        clientSecret,
        clientAssertionType,
        clientAssertion,
        codeVerifier,
        requestedResource,
        DpopProofService.Proofs.none());
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = AuthorizationCodeReuseException.class)
  public Map<String, Object> exchangeCodeForTokens(
      String authorization,
      String code,
      String redirectUri,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String codeVerifier,
      String requestedResource,
      DpopProofService.Proofs proofs) {
    OAuthParameters.required(code);
    OAuthParameters.required(redirectUri);
    Client authenticated =
        clientAuthenticationService.authenticate(
            authorization, clientId, clientSecret, clientAssertionType, clientAssertion);
    if (!TokenDigests.isCredential(code)) throw oauth("invalid_grant");
    AuthCode candidateCode =
        codeRepo
            .findById(TokenDigests.digest(code))
            .filter(c -> c.getClient().getClientId().equals(authenticated.getClientId()))
            .orElseThrow(() -> oauth("invalid_grant"));
    if (users
        .findByUserIdForUpdate(candidateCode.getUser().getUserId())
        .filter(es.construk.authserver.jpa.entity.User::isEnabled)
        .isEmpty()) throw oauth("invalid_grant");
    // A concurrent first redemption may have committed while waiting for the user lock.
    // Refresh before locating the family; always lock family before its credentials/code.
    refreshCode(candidateCode);
    var issuedFamily = candidateCode.getFamily();
    if (issuedFamily != null)
      issuedFamily = grants.lock(issuedFamily.getId()).orElseThrow(() -> oauth("invalid_grant"));
    AuthCode ac =
        codeRepo
            .findByCodeForUpdate(TokenDigests.digest(code))
            .filter(c -> TokenDigests.matches(code, c.getCode()))
            .orElseThrow(() -> oauth("invalid_grant"));
    refreshCode(ac);
    if (!ac.getClient().getClientId().equals(authenticated.getClientId())
        || !ac.getRedirectUri().equals(redirectUri)) {
      throw oauth("invalid_grant");
    }

    Client client = ac.getClient();
    lockClientPolicy(client);

    // PKCE
    if (!pkceMatches(
        ac.getCodeChallengeMethod(),
        ac.getCodeChallenge(),
        codeVerifier,
        client.isRequirePkce() || !client.isConfidential())) {
      throw oauth("invalid_grant"); // PKCE mismatch
    }

    // Check ownership, redirect and PKCE before allowing replay to revoke anything.
    // Used codes remain replay evidence even after their short redemption expiry.
    if (ac.isUsed()) {
      if (issuedFamily != null) {
        grants.revokeLocked(issuedFamily, "AUTHORIZATION_CODE_REUSE");
        throw new AuthorizationCodeReuseException();
      }
      throw oauth("invalid_grant");
    }
    if (!ac.getExpiresAt().isAfter(Instant.now()) || !ac.getUser().isEnabled())
      throw oauth("invalid_grant");
    authorizationService.validateGrant(client, "authorization_code");
    authorizationService.validateCodeState(ac);
    String jkt = dpopKey(client, proofs, false);
    enforceUserSecurity(ac.getUser().getUserId(), client.getClientId());
    validateClaimsForGrant(ac.getScopes(), ac.getClaimsRequest(), client);

    String userId = ac.getUser().getUserId();
    String subject = pairwiseSubjects.subjectForIssuance(client, userId);
    requireCurrentClientScopes(client, ac.getScopes(), "invalid_grant");
    String audience = resolveAudience(client, ac.getResource());
    String resource = ResourceIndicators.validate(requestedResource);
    if (resource != null
        && (!resource.equals(audience)
            || !audienceRepository
                .findAudValuesByClientId(client.getClientId())
                .contains(resource))) throw oauth("invalid_target");

    // Mark code used
    ac.setUsed(true);
    codeRepo.save(ac);

    // Emitir tokens
    Instant now = Instant.now();
    boolean wantsOffline = OAuthScopes.parse(ac.getScopes()).contains("offline_access");

    var format = tokenPolicy.format(client);
    long accessTtl = tokenPolicy.lifetimeSeconds(client, format);
    Instant atExp = now.plusSeconds(accessTtl);
    String accessToken =
        accessToken(client, userId, subject, ac.getScopes(), audience, now, atExp, format, jkt);
    String refreshToken = wantsOffline ? randomUrlSafe(64) : null;

    String idToken =
        signIdentity(
            accessToken,
            client,
            subject,
            now,
            ac.getNonce(),
            ac.getAuthenticatedAt(),
            ac.getAuthenticationMethods(),
            ac.getBinding(),
            ac.getUser(),
            ac.getScopes(),
            ac.getClaimsRequest());

    Token t = new Token();
    t.setCreatedAt(now);
    t.setAccessToken(TokenDigests.digest(accessToken));
    t.setIdToken(idToken);
    t.setClient(ac.getClient());
    t.setUser(ac.getUser());
    t.setScopes(ac.getScopes());
    t.setAccessTokenFormat(format);
    t.setExpiresAt(atExp);
    t.setRevoked(false);
    t.setAudience(audience);
    t.setTokenType(tokenType(jkt));
    t.setDpopJkt(jkt);
    var refreshLifetimes = wantsOffline ? tokenPolicy.lifetimes(client) : null;
    if (wantsOffline) {
      t.setRefreshToken(TokenDigests.digest(refreshToken));
      Instant rtExp = now.plusSeconds(refreshLifetimes.refreshMaxSeconds());
      t.setRefreshExpiresAt(rtExp);
    }
    t.setFamily(grants.create(ac, now, atExp, t.getRefreshExpiresAt(), audience));
    ac.setFamily(t.getFamily());
    tokenRepo.save(t);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("token_type", tokenType(jkt));
    body.put("expires_in", accessTtl);
    body.put("access_token", accessToken);
    body.put("scope", t.getScopes());
    body.put("id_token", idToken);
    if (wantsOffline) {
      body.put("refresh_token", refreshToken);
      refreshSessionLimits(body, client, now, t.getRefreshExpiresAt(), refreshLifetimes.refreshIdleSeconds());
    }
    return body;
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = RefreshTokenReuseException.class)
  public Map<String, Object> exchangeRefreshToken(
      String authorization, String refreshToken, String clientId, String clientSecret) {
    return exchangeRefreshToken(authorization, refreshToken, clientId, clientSecret, null, null, null);
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = RefreshTokenReuseException.class)
  public Map<String, Object> exchangeRefreshToken(
      String authorization,
      String refreshToken,
      String clientId,
      String clientSecret,
      String requestedScope) {
    return exchangeRefreshToken(
        authorization, refreshToken, clientId, clientSecret, null, null, requestedScope);
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = RefreshTokenReuseException.class)
  public Map<String, Object> exchangeRefreshToken(
      String authorization,
      String refreshToken,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String requestedScope) {
    return exchangeRefreshToken(
        authorization,
        refreshToken,
        clientId,
        clientSecret,
        clientAssertionType,
        clientAssertion,
        requestedScope,
        null);
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = RefreshTokenReuseException.class)
  public Map<String, Object> exchangeRefreshToken(
      String authorization,
      String refreshToken,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String requestedScope,
      String requestedResource) {
    return exchangeRefreshToken(
        authorization,
        refreshToken,
        clientId,
        clientSecret,
        clientAssertionType,
        clientAssertion,
        requestedScope,
        requestedResource,
        DpopProofService.Proofs.none());
  }

  @Transactional(
      isolation = Isolation.READ_COMMITTED,
      noRollbackFor = RefreshTokenReuseException.class)
  public Map<String, Object> exchangeRefreshToken(
      String authorization,
      String refreshToken,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion,
      String requestedScope,
      String requestedResource,
      DpopProofService.Proofs proofs) {
    OAuthParameters.required(refreshToken);
    Client authenticated =
        clientAuthenticationService.authenticate(
            authorization, clientId, clientSecret, clientAssertionType, clientAssertion);
    if (!TokenDigests.isCredential(refreshToken)) throw oauth("invalid_grant");
    // Lock the independent family before the credential, including ancestor reuse.
    Token candidate =
        tokenRepo
            .findByRefreshToken(TokenDigests.digest(refreshToken))
            .orElseThrow(() -> oauth("invalid_grant"));
    if (candidate.getFamilyId() == null
        || !candidate.getClient().getClientId().equals(authenticated.getClientId()))
      throw oauth("invalid_grant");
    if (users
        .findByUserIdForUpdate(candidate.getUser().getUserId())
        .filter(es.construk.authserver.jpa.entity.User::isEnabled)
        .isEmpty()) throw oauth("invalid_grant");
    grants.lock(candidate.getFamilyId()).orElseThrow(() -> oauth("invalid_grant"));
    // Preliminary lookup may precede a concurrent commit; discard its cached credential state.
    if (entityManager != null) entityManager.refresh(candidate);
    Token old =
        tokenRepo
            .findByRefreshTokenForUpdate(TokenDigests.digest(refreshToken))
            .filter(t -> TokenDigests.matches(refreshToken, t.getRefreshToken()))
            .orElseThrow(() -> oauth("invalid_grant"));

    // Rechaza tokens de otros clientes
    if (!old.getClient().getClientId().equals(authenticated.getClientId())) {
      throw oauth("invalid_grant");
    }

    Client client = old.getClient();
    lockClientPolicy(client);
    var family = old.getFamily();
    if (family == null || !OAuthScopes.isValid(family.getGrant().getScopes()))
      throw oauth("invalid_grant");
    authorizationService.validateGrant(client, "refresh_token");
    if (old.getReplacedByRefreshId() != null || old.isReuseDetected()) {
      old.setReuseDetected(true);
      tokenRepo.saveAndFlush(old);
      family.setReuseDetected(true);
      grants.revokeLocked(family, "REFRESH_REUSE");
      es.construk.authserver.ops.AuthMetrics.refreshReuse();
      throw new RefreshTokenReuseException();
    }
    if (!old.getUser().isEnabled()) throw oauth("invalid_grant");
    enforceUserSecurity(old.getUser().getUserId(), client.getClientId());
    // RFC 9449 §5: a public client's refresh token stays bound to the key it was issued for.
    boolean boundRefresh = old.getDpopJkt() != null && !client.isConfidential();
    String jkt = dpopKey(client, proofs, boundRefresh);
    if (boundRefresh && !old.getDpopJkt().equals(jkt)) throw DpopProofService.invalidProof();

    // Caducidad o revocación
    Instant now = Instant.now();
    if (!GrantLifecycleService.active(old, now)
        || old.isRevoked()
        || old.getRefreshExpiresAt() == null
        || !old.getRefreshExpiresAt().isAfter(now)) {
      throw oauth("invalid_grant");
    }
    // Application session inactivity: the newest refresh token was issued at the last use.
    long refreshIdle = tokenPolicy.lifetimes(client).refreshIdleSeconds();
    if (old.getCreatedAt() != null && old.getCreatedAt().plusSeconds(refreshIdle).isBefore(now))
      throw oauth("invalid_grant");

    String userId = old.getUser().getUserId();
    String subject = pairwiseSubjects.subjectForIssuance(client, userId);
    String resource = ResourceIndicators.validate(requestedResource);
    String audience = old.getAudience() != null ? old.getAudience() : resolveAudience(client);
    if (!isAuthorizedAudienceForRefresh(client, audience)
        || (resource != null && !resource.equals(audience)))
      throw oauth("invalid_target");

    // Rotación: crear nuevo par tokens
    String grantedScope = family.getGrant().getScopes();
    boolean groupSwitch = GroupSelection.selectable(client);
    String effectiveScope =
        groupSwitch
            ? switchableScope(grantedScope, old.getScopes(), requestedScope, userId)
            : effectiveScope(grantedScope, requestedScope);
    Set<String> allowedScopes = currentClientScopes(client);
    Set<String> grantedScopes = OAuthScopes.parse(grantedScope);
    if (!GroupSelection.allowed(client, allowedScopes, OAuthScopes.parse(effectiveScope))
        || (grantedScopes.contains("openid") && !allowedScopes.contains("openid"))
        || (grantedScopes.contains("offline_access")
            && !allowedScopes.contains("offline_access"))) throw oauth("invalid_scope");
    if (!groupSwitch) validateGroupSelectorSubset(grantedScope, effectiveScope);
    String previousGroup = GroupSelection.selected(old.getScopes());
    String nextGroup = GroupSelection.selected(effectiveScope);
    if (groupSwitch && audit != null && !Objects.equals(previousGroup, nextGroup))
      audit.record(
          "SWITCH_ACTIVE_GROUP",
          "USER",
          userId,
          client.getApp() == null ? null : client.getApp().getCode(),
          "client=" + client.getClientId() + " group=" + (nextGroup == null ? "*" : nextGroup));
    validateClaimsForGrant(grantedScope, family.getGrant().getClaimsRequest(), client);
    var format = tokenPolicy.format(client);
    long accessTtl = tokenPolicy.lifetimeSeconds(client, format);
    Instant atExp = now.plusSeconds(accessTtl);
    String newAccess =
        accessToken(
            client, userId, subject, effectiveScope, audience, now, atExp, format, jkt);
    String newRefresh = randomUrlSafe(64);

    Token neo = new Token();
    neo.setCreatedAt(now);
    neo.setAccessToken(TokenDigests.digest(newAccess));
    neo.setIdToken(
        signIdentity(
            newAccess,
            client,
            subject,
            now,
            null,
            family.getGrant().getAuthenticatedAt(),
            family.getGrant().getAuthenticationMethods(),
            family.getGrant().getBinding(),
            old.getUser(),
            effectiveScope,
            family.getGrant().getClaimsRequest()));
    neo.setRefreshToken(TokenDigests.digest(newRefresh));
    neo.setClient(client);
    neo.setUser(old.getUser());
    neo.setScopes(effectiveScope);
    neo.setFamily(family);
    neo.setAccessTokenFormat(format);
    neo.setExpiresAt(atExp);
    neo.setRefreshExpiresAt(
        family.getRefreshExpiresAt()); // rotation must not extend the original grant indefinitely
    neo.setRevoked(false);
    neo.setParentRefreshId(old.getId()); // encadenado
    neo.setAudience(audience);
    neo.setTokenType(tokenType(jkt));
    neo.setDpopJkt(jkt);
    tokenRepo.save(neo);

    // Marcar viejo como rotado/revocado
    old.setRevoked(true);
    old.setReplacedByRefreshId(neo.getId());
    tokenRepo.save(old);
    grants.rotated(family, now, neo.getExpiresAt());
    // Using the application keeps the single sign-on alive (inactivity counts from the last use).
    var binding = family.getGrant().getBinding();
    if (opSessions != null && binding != null && binding.getRevokedAt() == null)
      opSessions.touch(binding.getSession().getId(), now);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("token_type", tokenType(jkt));
    body.put("expires_in", accessTtl);
    body.put("access_token", newAccess);
    body.put("scope", effectiveScope);
    body.put("id_token", neo.getIdToken());
    body.put("refresh_token", newRefresh);
    refreshSessionLimits(body, client, now, neo.getRefreshExpiresAt(), refreshIdle);
    return body;
  }

  /** Private, additive metadata for RPs that use session profiles (RFC 6749 section 5.1). */
  private void refreshSessionLimits(
      Map<String, Object> body, Client client, Instant now, Instant expiresAt, long idleSeconds) {
    if (!client.isTokenLifetimesInherited()) return;
    body.put("refresh_expires_in", Math.max(1, java.time.Duration.between(now, expiresAt).getSeconds()));
    body.put("refresh_idle_timeout", idleSeconds);
  }

  private String accessToken(
      Client client,
      String internalUserId,
      String subject,
      String scope,
      String audience,
      Instant now,
      Instant expiresAt,
      es.construk.authserver.data.internal.AccessTokenFormat format,
      String jkt) {
    if (format == es.construk.authserver.data.internal.AccessTokenFormat.OPAQUE)
      return randomUrlSafe(64);
    return jwtService.signAccessToken(
        b -> {
          if (jkt != null) b.claim("cnf", Map.of("jkt", jkt));
          AccessTokenClaims.merge(
                  accessTokenCustomizers, client, internalUserId, scope, audience)
              .forEach(b::claim);
          b.issuer(jwtService.getIssuer())
              .subject(subject)
              .audience(audience)
              .issueTime(Date.from(now))
              .expirationTime(Date.from(expiresAt))
              .jwtID(UUID.randomUUID().toString())
              .claim("client_id", client.getClientId())
              .claim("scope", scope);
        });
  }

  private String serviceAccessToken(
      Client client,
      String scope,
      String audience,
      Instant now,
      Instant expiresAt,
      es.construk.authserver.data.internal.AccessTokenFormat format,
      String jkt) {
    if (format == es.construk.authserver.data.internal.AccessTokenFormat.OPAQUE)
      return randomUrlSafe(64);
    return jwtService.signAccessToken(
        b -> {
          if (jkt != null) b.claim("cnf", Map.of("jkt", jkt));
          b.issuer(jwtService.getIssuer())
                .subject(client.getClientId())
                .audience(audience)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(expiresAt))
                .jwtID(UUID.randomUUID().toString())
                .claim("client_id", client.getClientId())
                .claim("scope", scope);
        });
  }

  private String signIdentity(
      String access,
      Client client,
      String subject,
      Instant now,
      String nonce,
      Instant authenticatedAt,
      String methods,
      es.construk.authserver.jpa.entity.OpClientBinding binding,
      es.construk.authserver.jpa.entity.User user,
      String scope,
      String claimsRequest) {
    OidcClaimsRequest.Request requested =
        OidcClaimsRequest.validate(claimsRequest, client.getAllowedClaims(), scope);
    if (!requested.subjectMatches(subject)) throw oauth("invalid_grant");
    return jwtService.signIdToken(
        access,
        client.getIdTokenSignedResponseAlg(),
        b -> {
          b.issuer(jwtService.getIssuer())
              .subject(subject)
              .audience(client.getClientId())
              .issueTime(Date.from(now))
              .expirationTime(Date.from(now.plusSeconds(tokenPolicy.lifetimes(client).idSeconds())));
          if (nonce != null && !nonce.isBlank()) b.claim("nonce", nonce);
          if (authenticatedAt != null) b.claim("auth_time", authenticatedAt.getEpochSecond());
          if (methods != null && !methods.isBlank()) {
            List<String> amr = List.of(methods.split("\\s+"));
            b.claim("amr", amr);
            b.claim("acr", AcrLevels.of(amr));
          }
          if (binding != null) b.claim("sid", binding.getId());
          IdentityClaims.forRequestedUser(user, subject, requested, "id_token")
              .forEach(
                  (name, value) -> {
                    if (!"sub".equals(name)) b.claim(name, value);
                  });
        });
  }

  private static void validateClaimsForGrant(String scope, String claimsRequest, Client client) {
    try {
      OidcClaimsRequest.validate(claimsRequest, client.getAllowedClaims(), scope);
    } catch (OidcClaimsRequest.RequestException ex) {
      throw oauth("invalid_grant");
    }
  }

  private Set<String> currentClientScopes(Client client) {
    // Read child rows after subjectForIssuance locks the client; a managed collection may be stale.
    if (entityManager != null) {
      return new HashSet<>(
          entityManager
              .createQuery(
                  "select s.scope from ClientScope s where s.client.clientId = :clientId",
                  String.class)
              .setParameter("clientId", client.getClientId())
              .getResultList());
    }
    return client.getAllowedScopes().stream()
        .map(ClientScope::getScope)
        .collect(java.util.stream.Collectors.toSet());
  }

  private void requireCurrentClientScopes(Client client, String scope, String error) {
    if (!GroupSelection.allowed(client, currentClientScopes(client), OAuthScopes.parse(scope)))
      throw oauth(error);
  }

  /**
   * Multigrupo (P2.22): a selectable client renews with the scope it had (keeping its active
   * group) or narrows it, and may name another active group with {@code group:<slug>} if the person
   * is a member right now. Selectors are not part of the grant: consent covers the app.
   */
  private String switchableScope(
      String granted, String current, String requested, String userId) {
    String wanted =
        OAuthParameters.optional(requested) == null
            ? (current != null && OAuthScopes.isValid(current) ? current : granted)
            : requested;
    if (!OAuthScopes.isValid(wanted)) throw oauth("invalid_scope");
    var base = OAuthScopes.parse(GroupSelection.withoutSelectors(granted));
    var scopes = OAuthScopes.parse(wanted);
    var selectors = GroupClaims.activeGroups(wanted);
    if (selectors.size() > 1) throw oauth("invalid_scope");
    for (String s : scopes)
      if (!GroupSelection.isSelector(s) && !base.contains(s)) throw oauth("invalid_scope");
    String group = selectors.isEmpty() ? null : selectors.iterator().next();
    if (group != null
        && (!GroupSelection.SLUG.matcher(group).matches()
            || groupSelection == null
            || !groupSelection.isActiveMember(userId, group))) throw oauth("invalid_scope");
    return GroupSelection.withSelector(String.join(" ", scopes), group);
  }

  private static void validateGroupSelectorSubset(String parentScope, String derivedScope) {
    if (!GroupClaims.groupSelectorsAreSubset(parentScope, derivedScope)) throw oauth("invalid_scope");
  }

  private static String effectiveScope(String granted, String requested) {
    if (OAuthParameters.optional(requested) == null) return OAuthScopes.canonical(granted);
    var scopes = OAuthScopes.parse(requested);
    if (!OAuthScopes.parse(granted).containsAll(scopes)) throw oauth("invalid_scope");
    return String.join(" ", scopes);
  }

  private static boolean pkceMatches(
      String method, String storedChallenge, String verifier, boolean required) {
    if (storedChallenge == null || storedChallenge.isBlank())
      return !required && (verifier == null || verifier.isBlank());
    if (verifier == null || !verifier.matches("[A-Za-z0-9._~-]{43,128}")) return false;
    if ("S256".equals(method)) {
      String computed = base64UrlSha256(verifier);
      return constantEq(storedChallenge, computed);
    }
    return false;
  }

  private static String base64UrlSha256(String s) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      byte[] digest = md.digest(s.getBytes(StandardCharsets.US_ASCII));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static boolean constantEq(String a, String b) {
    if (a == null || b == null) return false;
    if (a.length() != b.length()) return false;
    int r = 0;
    for (int i = 0; i < a.length(); i++) r |= a.charAt(i) ^ b.charAt(i);
    return r == 0;
  }

  private void refreshCode(AuthCode code) {
    if (entityManager == null) return;
    try {
      entityManager.refresh(code);
    } catch (jakarta.persistence.EntityNotFoundException deletedConcurrently) {
      throw oauth("invalid_grant");
    }
  }

  /** Serialize token issuance with administrative updates to client policy. */
  private void lockClientPolicy(Client client) {
    if (entityManager == null) return;
    try {
      entityManager.refresh(
          client, jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
    } catch (jakarta.persistence.EntityNotFoundException deletedConcurrently) {
      throw new es.construk.authserver.exception.OAuthClientAuthException();
    }
  }

  private static OAuthJsonException oauth(String code) {
    return new OAuthJsonException(code); // tu @ControllerAdvice → {"error": code}
  }

  private static String randomUrlSafe(int bytes) {
    byte[] b = new byte[bytes];
    RANDOM.nextBytes(b);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }

  private String resolveAudience(Client client) {
    return resolveAudience(client, null);
  }

  private String resolveAudience(Client client, String resource) {
    List<String> audValues = audienceRepository.findAudValuesByClientId(client.getClientId());
    String requested = ResourceIndicators.validate(resource);
    if (requested != null) {
      if (!audValues.contains(requested)) throw oauth("invalid_target");
      return requested;
    }
    if (audValues.size() > 1)
      throw oauth(
          "invalid_target"); // this server issues tokens for one resource audience per client
    if (!audValues.isEmpty()) {
      return audValues.get(0);
    }
    if (client.isAudiencePolicyConfigured()) throw oauth("invalid_target");
    return fallbackAudience(client);
  }

  private String fallbackAudience(Client client) {
    if (client.getApp() != null && client.getApp().getCode() != null) {
      return client.getApp().getCode();
    }
    return client.getClientId();
  }

  private boolean isAuthorizedAudienceForRefresh(Client client, String audience) {
    List<String> authorized = audienceRepository.findAudValuesByClientId(client.getClientId());
    // The legacy fallback is issuable only while the client has no assigned audience.
    return authorized.contains(audience)
        || (!client.isAudiencePolicyConfigured()
            && authorized.isEmpty()
            && fallbackAudience(client).equals(audience));
  }

  private String resolveServiceAudience(Client client, String resource) {
    List<String> authorized = audienceRepository.findAudValuesByClientId(client.getClientId());
    String requested = ResourceIndicators.validate(resource);
    if (requested != null) {
      if (!authorized.contains(requested)) throw oauth("invalid_target");
      return requested;
    }
    if (authorized.size() != 1) throw oauth("invalid_target");
    return authorized.get(0);
  }

  private void enforceUserSecurity(String userId, String clientId) {
    if (!accountSecurityService.isPwdAllowed(userId, clientId)
        || !accountSecurityService.isMfaAllowed(userId, clientId)) {
      throw oauth("invalid_grant");
    }
    try {
      accountSecurityService.enforcePasswordAgeOrThrow(userId, clientId);
    } catch (es.construk.authserver.exception.PasswordExpiredException ex) {
      throw oauth("invalid_grant");
    }
  }
}
