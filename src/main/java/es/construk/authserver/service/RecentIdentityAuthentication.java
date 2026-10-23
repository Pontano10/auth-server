package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.util.TokenDigests;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityNotFoundException;
import jakarta.persistence.PersistenceContext;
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
  private final GrantLifecycleService grants;
  private final PairwiseSubjectService pairwiseSubjects;
  @PersistenceContext private EntityManager entityManager;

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
            .noneMatch(es.construk.authserver.security.FactorProviderRegistry::currentMfaMethod))
      throw required();
    if (methods.contains(es.construk.authserver.security.FactorProviderRegistry.WEBAUTHN_AMR)) {
      var proof = token.getFamily().getGrant().getFactorProof();
      if (proof == null
          || !Boolean.TRUE.equals(proof.getUv())
          || proof.getCredentialId() == null
          || !recent(proof.getVerifiedAt(), Instant.now())) throw required();
    }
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
    var candidateFamily = token.getFamily();
    if (candidateFamily == null || candidateFamily.getId() == null)
      throw required();
    // The same user -> family order as revocation and token exchange keeps step-up evidence live
    // until the privileged operation commits. Refresh after waiting for another transaction.
    grants.lock(candidateFamily.getId()).orElseThrow(RecentIdentityAuthentication::required);
    if (entityManager != null) {
      try {
        entityManager.refresh(token);
      } catch (EntityNotFoundException ex) {
        throw required();
      }
    }
    var now = Instant.now();
    if (!TokenDigests.matches(raw, token.getAccessToken())
        || token.isRevoked()
        || token.isReuseDetected()
        || !token.getExpiresAt().isAfter(now)
        || !token.getUser().isEnabled()
        || !GrantLifecycleService.active(token, now)) throw required();
    String actor = token.getUser().getUserId();
    String tokenSubject;
    try {
      tokenSubject = pairwiseSubjects.subjectForExisting(token.getClient(), actor);
    } catch (IllegalStateException ex) {
      throw required();
    }
    if (!tokenSubject.equals(bearer.getTokenAttributes().get("sub"))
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
        || binding.getRevokedAt() != null
        || binding.getClient() == null
        || !grant.getClient().getClientId().equals(binding.getClient().getClientId()))
      throw required();
    var session = binding.getSession();
    // Evidence from another user's or another client's session never elevates this token.
    if (session.getUser() == null
        || !actor.equals(session.getUser().getUserId())
        || session.getRevokedAt() != null
        || !session.getExpiresAt().isAfter(now)
        || !session.getAbsoluteExpiresAt().isAfter(now)
        || session.getSecurityEpoch() != token.getUser().getSecurityEpoch()) throw required();
    return token;
  }

  public static boolean recent(Instant authenticatedAt, Instant now) {
    return authenticatedAt != null
        && !authenticatedAt.isAfter(now)
        && !authenticatedAt.isBefore(now.minusSeconds(300));
  }

  private static ResponseStatusException required() {
    return new es.construk.authserver.exception.IdentityReauthenticationRequiredException();
  }
}
