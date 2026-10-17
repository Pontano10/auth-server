package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.Arrays;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import org.springframework.web.server.ResponseStatusException;

/**
 * Fresh human authentication comes from the persisted grant, never from a refreshed token's iat.
 */
@Service
@RequiredArgsConstructor
public class RecentIdentityAuthentication {
  private final TokenRepository tokens;

  @Transactional(propagation = Propagation.MANDATORY)
  public void require(String targetUserId, boolean allowSuperadmin) {
    validate(targetUserId, allowSuperadmin);
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public String requireMfa(String targetUserId, boolean allowSuperadmin) {
    var token = validate(targetUserId, allowSuperadmin);
    var methods = Arrays.asList(token.getFamily().getGrant().getAuthenticationMethods().split(" "));
    if (!methods.contains("mfa")
        || methods.stream()
            .noneMatch(
                m ->
                    m.equals("otp")
                        || m.equals("urn:construk:amr:coordinate_card")
                        || m.equals("urn:construk:amr:recovery_code"))) throw required();
    return token.getUser().getUserId();
  }

  private es.construk.authserver.jpa.entity.Token validate(
      String targetUserId, boolean allowSuperadmin) {
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    if (!(authentication instanceof BearerTokenAuthentication bearer)) throw required();
    String raw = bearer.getToken().getTokenValue();
    var token =
        tokens
            .findByAccessToken(TokenDigests.digest(raw))
            .orElseThrow(RecentIdentityAuthentication::required);
    var now = Instant.now();
    if (!TokenDigests.matches(raw, token.getAccessToken())
        || token.isRevoked()
        || token.isReuseDetected()
        || !token.getExpiresAt().isAfter(now)
        || !token.getUser().isEnabled()
        || !GrantLifecycleService.active(token, now)) throw required();
    String actor = token.getUser().getUserId();
    if (!actor.equals(bearer.getTokenAttributes().get("sub"))
        || (!actor.equals(targetUserId)
            && !(allowSuperadmin
                && bearer.getAuthorities().stream()
                    .anyMatch(a -> "ROLE_GLOBAL_superadmin".equals(a.getAuthority())))))
      throw required();
    var grant = token.getFamily().getGrant();
    var binding = grant.getBinding();
    if (!recent(grant.getAuthenticatedAt(), now)
        || grant.getAuthenticationMethods() == null
        || !Arrays.asList(grant.getAuthenticationMethods().split(" ")).contains("pwd")
        || binding == null
        || binding.getRevokedAt() != null) throw required();
    var session = binding.getSession();
    if (session.getRevokedAt() != null
        || !session.getExpiresAt().isAfter(now)
        || !session.getAbsoluteExpiresAt().isAfter(now)
        || session.getSecurityEpoch() != token.getUser().getSecurityEpoch()) throw required();
    return token;
  }

  static boolean recent(Instant authenticatedAt, Instant now) {
    return authenticatedAt != null
        && !authenticatedAt.isAfter(now)
        && !authenticatedAt.isBefore(now.minusSeconds(300));
  }

  private static ResponseStatusException required() {
    return new es.construk.authserver.exception.IdentityReauthenticationRequiredException();
  }
}
