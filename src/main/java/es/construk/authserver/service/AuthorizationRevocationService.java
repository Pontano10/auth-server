package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.*;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

/** Scope orchestration; GrantLifecycleService is the shared terminal-state writer for grants. */
@Service
@RequiredArgsConstructor
@Transactional(isolation = Isolation.READ_COMMITTED)
public class AuthorizationRevocationService {
  private final GrantLifecycleService grants;
  private final AuthCodeRepository codes;
  private final UserRepository users;
  private final OpSessionRepository sessions;
  private final TokenFamilyRepository families;
  private final ConsentRepository consents;
  private final OpSessionManager opSessions;
  private final AuditLogService audit;

  /** Credential changes invalidate all previous browser authentication as well as tokens. */
  public void revokeForUser(String userId) {
    revokeAll(userId, "CREDENTIAL_CHANGE");
  }

  /**
   * Recovery treats every existing session, including offline grants, as potentially compromised.
   */
  public void revokeForRecovery(String userId) {
    revokeAll(userId, "PASSWORD_RECOVERY");
  }

  public void revokeForFactorRecovery(String userId) {
    revokeAll(userId, "FACTOR_RECOVERY");
  }

  public void revokeAllSessions(String userId) {
    revokeAll(userId, "ALL_SESSIONS_REVOKED");
  }

  private void revokeAll(String userId, String reason) {
    var user = users.findByUserIdForUpdate(userId).orElse(null);
    if (user == null) return;
    user.setSecurityEpoch(Math.incrementExact(user.getSecurityEpoch()));
    user.setSecurityEpochChangedAt(java.time.Instant.now());
    for (String id : sessions.findIdsForUser(userId)) opSessions.revoke(id, userId, reason);
    grants.revokeExistingForUser(userId, null, reason);
    codes.invalidateAllForUser(userId);
    audit.record("REVOKE_ALL_SESSIONS", "USER", userId, null, reason);
  }

  /** Revokes even offline grants bound to this OP session; other devices remain usable. */
  public void revokeOpSession(String userId, String sessionId) {
    opSessions.revoke(sessionId, userId, "OP_SESSION_REVOKED");
    for (String id : families.findIdsForSession(sessionId))
      grants.lock(id).ifPresent(family -> grants.revokeLocked(family, "OP_SESSION_REVOKED"));
    codes.invalidateForSession(sessionId);
    audit.record("REVOKE_OP_SESSION", "OP_SESSION", sessionId, null, null);
  }

  public void revokeConsent(String userId, String clientId) {
    if (users.findByUserIdForUpdate(userId).isEmpty()) return;
    // Keep the subject gate from before deletion until all credentials/codes are invalidated.
    consents.deleteByUserUserIdAndClientClientId(userId, clientId);
    grants.revokeExistingForUser(userId, clientId, "CONSENT_REVOKED");
    codes.invalidateForUserAndClient(userId, clientId);
    audit.record("REVOKE_CONSENT", "CONSENT", userId + "|" + clientId, null, null);
  }

  /** Normal RP-initiated logout intentionally keeps established offline grants. */
  public void logout(HttpSession browser) {
    opSessions.close(browser);
  }
}
