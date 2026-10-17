package es.construk.authserver.service;

import es.construk.authserver.data.internal.TokenIntrospectionResult;
import es.construk.authserver.jpa.entity.Token;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.util.OAuthScopes;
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
  private final UserRoleRepository userRoleRepository;
  private final AudienceRepository audienceRepository;
  private final TokenIntrospectionResult BAD_TOKEN =
      new TokenIntrospectionResult(
          false, null, null, null, null, null, null, null, Map.of(), List.of(), List.of());

  @Transactional(readOnly = true)
  public TokenIntrospectionResult introspect(String tokenValue, String hint) {
    if (!TokenDigests.isToken(tokenValue)) return BAD_TOKEN;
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
    Map<String, Object> userClaims = IdentityClaims.forUser(user, scopes);
    userClaims.put("client_id", t.getClient().getClientId());
    if (t.getAudience() != null) userClaims.put("aud", t.getAudience());
    var roles = userRoleRepository.findByIdUserId(user.getUserId());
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
        user.getUserId(),
        t.getClient().getClientId(),
        scopeString,
        expiry,
        t.getCreatedAt(),
        t.getAudience(),
        userClaims,
        scopes,
        authorities);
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
}
