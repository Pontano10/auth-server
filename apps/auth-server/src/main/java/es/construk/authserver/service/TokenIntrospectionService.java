package es.construk.authserver.service;

import es.construk.authserver.data.internal.TokenIntrospectionResult;
import es.construk.authserver.jpa.entity.ServiceAccessToken;
import es.construk.authserver.jpa.entity.Token;
import es.construk.authserver.jpa.entity.client.ClientAuthMethod;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.ServiceAccessTokenRepository;
import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.jpa.repository.UserProfileRepository;
import es.construk.authserver.util.OAuthScopes;
import es.construk.authserver.util.OidcClaimsRequest;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class TokenIntrospectionService {

  private final TokenRepository tokenRepo;
  private final ServiceAccessTokenRepository serviceTokenRepo;
  private final EffectiveRoles effectiveRoles;
  private final AudienceRepository audienceRepository;
  private final PairwiseSubjectService pairwiseSubjects;
  private final UserProfileRepository profiles;
  private final List<AccessTokenClaimsCustomizer> accessTokenCustomizers;
  private final TokenIntrospectionResult BAD_TOKEN =
      new TokenIntrospectionResult(
          false, null, null, null, null, null, null, null, Map.of(), List.of(), List.of());

  @Transactional(readOnly = true)
  public TokenIntrospectionResult introspect(String tokenValue, String hint) {
    if (!TokenDigests.isToken(tokenValue)) return BAD_TOKEN;
    if (!"refresh_token".equals(hint)) {
      Optional<ServiceAccessToken> serviceToken = serviceAccess(tokenValue);
      if (serviceToken.isPresent()) return introspectServiceAccessToken(serviceToken.get());
    }
    Optional<Token> opt =
        switch (hint == null ? "" : hint) {
          case "access_token" -> access(tokenValue);
          case "refresh_token" -> refresh(tokenValue);
          default -> {
            Optional<Token> byAccess = access(tokenValue);
            yield byAccess.isPresent() ? byAccess : refresh(tokenValue);
          }
        };

    if (opt.isEmpty()) {
      return BAD_TOKEN;
    }

    Token t = opt.get();
    boolean isAccess = TokenDigests.matches(tokenValue, t.getAccessToken());
    Instant expiry = isAccess ? t.getExpiresAt() : t.getRefreshExpiresAt();
    boolean active =
        !t.isRevoked()
            && GrantLifecycleService.active(t, Instant.now())
            && !t.isReuseDetected()
            && t.getUser().isEnabled()
            && expiry != null
            && expiry.isAfter(Instant.now());
    if (!active) {
      return BAD_TOKEN;
    }

    List<String> scopes = List.copyOf(OAuthScopes.parse(t.getScopes()));
    var user = t.getUser();
    String subject;
    try {
      subject = pairwiseSubjects.subjectForExisting(t.getClient(), user.getUserId());
    } catch (IllegalStateException ex) {
      return BAD_TOKEN;
    }
    var userInfoRequest = userInfoClaims(t);
    Map<String, Object> userClaims = 
        IdentityClaims.forUser(
            user, scopes, subject, profiles.findById(user.getUserId()).orElse(null));
    if (userInfoRequest != null)
      userClaims.putAll(
          IdentityClaims.forRequestedUser(user, subject, userInfoRequest, "userinfo"));
    userClaims.put("client_id", t.getClient().getClientId());
    // RFC 9449 §6.2: the key a DPoP-bound token is tied to.
    if (t.getDpopJkt() != null) userClaims.put("cnf", Map.of("jkt", t.getDpopJkt()));
    if (t.getAudience() != null) userClaims.put("aud", t.getAudience());
    // Opaque access tokens carry the same extension claims a JWT would (e.g. app attributes).
    if (isAccess)
      userClaims.putAll(
          AccessTokenClaims.merge(
              accessTokenCustomizers,
              t.getClient(),
              user.getUserId(),
              t.getScopes(),
              t.getAudience()));
    var roles = effectiveRoles.forUser(user.getUserId(), t.getScopes());
    // ROLE_APP_xxx_YYY
    String targetApp =
        audienceRepository
            .findByAud(t.getAudience())
            .map(a -> a.getApp().getCode())
            .orElse(t.getClient().getApp() == null ? null : t.getClient().getApp().getCode());
    var auths = new LinkedHashSet<>(ApplicationAccessClaims.roles(roles, targetApp));
    userClaims.put("roles", List.copyOf(auths));

    List<GrantedAuthority> authorities =
        scopes.stream()
            .map(s -> new SimpleGrantedAuthority("SCOPE_" + s))
            .collect(Collectors.toCollection(LinkedList::new));
    authorities.addAll(auths.stream().map(SimpleGrantedAuthority::new).toList());

    String scopeString = t.getScopes(); // "openid profile email"

    return new TokenIntrospectionResult(
        true,
        t.getTokenType(),
        subject,
        t.getClient().getClientId(),
        scopeString,
        expiry,
        t.getCreatedAt(),
        t.getAudience(),
        userClaims,
        scopes,
        authorities);
  }

  private TokenIntrospectionResult introspectServiceAccessToken(ServiceAccessToken token) {
    Instant now = Instant.now();
    var client = token.getClient();
    boolean grantEnabled =
        client.getAllowedGrantTypes().stream()
            .anyMatch(g -> "client_credentials".equalsIgnoreCase(g.getGrantType()));
    boolean active =
        token.getRevokedAt() == null
            && token.getExpiresAt() != null
            && token.getExpiresAt().isAfter(now)
            && validClientCredentialsAuthentication(client)
            && grantEnabled
            && token.getAudience() != null
            && audienceRepository
                .findAudValuesByClientId(client.getClientId())
                .contains(token.getAudience())
            && validCurrentServiceScopes(token, client.getAllowedScopes());
    if (!active) return BAD_TOKEN;

    List<String> scopes = List.copyOf(OAuthScopes.parse(token.getScopes()));
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", client.getClientId());
    claims.put("client_id", client.getClientId());
    claims.put("scope", token.getScopes());
    claims.put("aud", token.getAudience());
    if (token.getDpopJkt() != null) claims.put("cnf", Map.of("jkt", token.getDpopJkt()));
    List<GrantedAuthority> authorities =
        scopes.stream()
            .map(scope -> new SimpleGrantedAuthority("SCOPE_" + scope))
            .collect(Collectors.toCollection(LinkedList::new));
    return new TokenIntrospectionResult(
        true,
        token.getTokenType(),
        client.getClientId(),
        client.getClientId(),
        token.getScopes(),
        token.getExpiresAt(),
        token.getCreatedAt(),
        token.getAudience(),
        claims,
        scopes,
        authorities);
  }

  private static boolean validClientCredentialsAuthentication(
      es.construk.authserver.jpa.entity.Client client) {
    if (!client.isConfidential()) return false;
    String registeredValue = client.getTokenEndpointAuthMethod();
    ClientAuthMethod method;
    try {
      method =
          registeredValue == null
              ? ClientAuthMethod.CLIENT_SECRET_BASIC
              : ClientAuthMethod.fromValue(registeredValue);
    } catch (IllegalArgumentException ex) {
      return false;
    }
    return switch (method) {
      case CLIENT_SECRET_BASIC, CLIENT_SECRET_POST -> client.getClientSecretHash() != null;
      case PRIVATE_KEY_JWT ->
          client.getClientSecretHash() == null
              && client.getClientJwks() != null
              && !client.getClientJwks().isBlank()
              && client.getTokenEndpointAuthSigningAlg() != null;
      case NONE -> false;
    };
  }

  private static boolean validCurrentServiceScopes(
      ServiceAccessToken token,
      List<es.construk.authserver.jpa.entity.client.ClientScope> clientScopes) {
    if (!OAuthScopes.isValid(token.getScopes())) return false;
    var scopes = OAuthScopes.parse(token.getScopes());
    if (scopes.contains("openid") || scopes.contains("offline_access")) return false;
    return clientScopes.stream()
        .map(es.construk.authserver.jpa.entity.client.ClientScope::getScope)
        .collect(Collectors.toSet())
        .containsAll(scopes);
  }

  private Optional<Token> access(String value) {
    return tokenRepo
        .findByAccessToken(TokenDigests.digest(value))
        .filter(t -> TokenDigests.matches(value, t.getAccessToken()));
  }

  private Optional<Token> refresh(String value) {
    return tokenRepo
        .findByRefreshToken(TokenDigests.digest(value))
        .filter(t -> TokenDigests.matches(value, t.getRefreshToken()));
  }

  private Optional<ServiceAccessToken> serviceAccess(String value) {
    return serviceTokenRepo
        .findByAccessToken(TokenDigests.digest(value))
        .filter(t -> TokenDigests.matches(value, t.getAccessToken()));
  }

  /** Null means no explicit UserInfo claim request, so the normal scope profile applies. */
  private OidcClaimsRequest.Request userInfoClaims(Token token) {
    var family = token.getFamily();
    if (family == null || family.getGrant() == null) return null;
    final OidcClaimsRequest.Request request;
    try {
      request = OidcClaimsRequest.parse(family.getGrant().getClaimsRequest());
    } catch (OidcClaimsRequest.RequestException ex) {
      return OidcClaimsRequest.Request.none();
    }
    if (request.userInfo().isEmpty()) return null;
    var allowed = token.getClient().getAllowedClaims();
    if (allowed == null) return OidcClaimsRequest.Request.none();
    try {
      return request.restrictTo(allowed);
    } catch (OidcClaimsRequest.RequestException ex) {
      return OidcClaimsRequest.Request.none();
    }
  }
}
