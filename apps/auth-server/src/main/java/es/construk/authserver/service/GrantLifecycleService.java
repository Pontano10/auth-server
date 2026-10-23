package es.construk.authserver.service;

import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Transactional
public class GrantLifecycleService {
  private final AuthorizationGrantRepository grants;
  private final TokenFamilyRepository families;
  private final OpClientBindingRepository bindings;
  private final TokenRepository tokens;
  private final OpSessionManager opSessions;
  private final UserRepository users;
  @PersistenceContext private EntityManager entityManager;

  public TokenFamily create(
      AuthCode code, Instant now, Instant accessExpiry, Instant refreshExpiry, String audience) {
    var binding = code.getBinding();
    if (binding != null) {
      try {
        opSessions.requireActive(binding.getSession().getId(), code.getUser().getUserId());
      } catch (OAuthJsonException ex) {
        throw new OAuthJsonException("invalid_grant");
      }
      if (binding.getRevokedAt() != null
          || !binding.getClient().getClientId().equals(code.getClient().getClientId()))
        throw new OAuthJsonException("invalid_grant");
    }
    var grant = new AuthorizationGrant();
    grant.setUser(code.getUser());
    grant.setSecurityEpoch(code.getSecurityEpoch());
    grant.setClient(code.getClient());
    grant.setBinding(binding);
    grant.setScopes(code.getScopes());
    grant.setClaimsRequest(code.getClaimsRequest());
    grant.setAudience(audience);
    grant.setAuthenticatedAt(code.getAuthenticatedAt());
    grant.setAuthenticationMethods(code.getAuthenticationMethods());
    grant.setFactorProof(code.getFactorProof());
    grant.setCreatedAt(now);
    grant.setExpiresAt(later(accessExpiry, refreshExpiry));
    grants.save(grant);
    var family = new TokenFamily();
    family.setGrant(grant);
    family.setCreatedAt(now);
    family.setLastUsedAt(now);
    family.setRefreshExpiresAt(refreshExpiry);
    family.setExpiresAt(grant.getExpiresAt());
    return families.save(family);
  }

  public Optional<TokenFamily> lock(String familyId) {
    var candidate = families.findById(familyId);
    if (candidate.isEmpty()
        || users.findByUserIdForUpdate(candidate.get().getGrant().getUser().getUserId()).isEmpty())
      return Optional.empty();
    if (entityManager == null) return families.findForUpdate(familyId);
    try {
      // The preliminary read may precede a blocked user lock. Refresh WITH the lock:
      // a versioned query against its stale managed instance can fail before a later refresh.
      TokenFamily family = candidate.get();
      entityManager.refresh(family, LockModeType.PESSIMISTIC_WRITE);
      entityManager.refresh(family.getGrant(), LockModeType.PESSIMISTIC_WRITE);
      return Optional.of(family);
    } catch (EntityNotFoundException ex) {
      return Optional.empty();
    }
  }

  public void rotated(TokenFamily family, Instant now, Instant accessExpiry) {
    family.setLastUsedAt(now);
    family.setExpiresAt(later(accessExpiry, family.getRefreshExpiresAt()));
    family.getGrant().setExpiresAt(family.getExpiresAt());
  }

  /** Caller takes this family's lock before any credential lock. */
  public void revokeLocked(TokenFamily family, String reason) {
    if (family.getRevokedAt() == null) {
      family.setRevokedAt(Instant.now());
      family.setRevocationReason(reason);
    }
    if (family.getGrant().getRevokedAt() == null) {
      family.getGrant().setRevokedAt(family.getRevokedAt());
      family.getGrant().setRevocationReason(family.getRevocationReason());
    }
    tokens.revokeFamily(family.getId());
  }

  public void revokeExistingForUser(String userId, String clientId, String reason) {
    if (users.findByUserIdForUpdate(userId).isEmpty()) return;
    // Stable order prevents inverse family-lock order across concurrent batch revocations.
    for (String id : families.findIdsForUser(userId, clientId))
      lock(id).ifPresent(family -> revokeLocked(family, reason));
  }

  public void deleteClientState(String clientId) {
    // Credentials and codes must already have been deleted by the surrounding transaction.
    families.deleteAllByClientId(clientId);
    grants.deleteAllByClientId(clientId);
    bindings.deleteAllByClientId(clientId);
  }

  public static boolean active(Token token, Instant now) {
    var family = token.getFamily();
    if (family == null
        || family.getRevokedAt() != null
        || family.isReuseDetected()
        || !family.getExpiresAt().isAfter(now)) return false;
    var grant = family.getGrant();
    return grant != null
        && grant.getSecurityEpoch() == grant.getUser().getSecurityEpoch()
        && grant.getRevokedAt() == null
        && grant.getExpiresAt().isAfter(now)
        && grant.getUser().getUserId().equals(token.getUser().getUserId())
        && grant.getClient().getClientId().equals(token.getClient().getClientId());
  }

  private static Instant later(Instant access, Instant refresh) {
    return refresh != null && refresh.isAfter(access) ? refresh : access;
  }
}
