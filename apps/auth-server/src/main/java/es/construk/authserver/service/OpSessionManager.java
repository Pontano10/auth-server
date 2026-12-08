package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.web.AuthenticationEvidence;
import jakarta.persistence.*;
import jakarta.servlet.http.HttpSession;
import java.io.Serializable;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class OpSessionManager {
  private static final String ATTRIBUTE = OpSessionManager.class.getName();

  private record Reference(String id, String userId, Instant authenticatedAt)
      implements Serializable {}

  private final OpSessionRepository sessions;
  private final OpClientBindingRepository bindings;
  private final UserRepository users;
  private final OidcProperties properties;
  private final BackchannelLogoutService backchannel;
  @PersistenceContext private EntityManager entityManager;

  /** Only server-held password/MFA evidence may establish or renew an OP session. */
  @Transactional
  public String current(HttpSession browser, String userId, AuthenticationEvidence evidence) {
    if (evidence == null) return null;
    User currentUser = users.findByUserIdForUpdate(userId).filter(User::isEnabled).orElse(null);
    if (currentUser == null || evidence.securityEpoch() != currentUser.getSecurityEpoch())
      return null;
    Instant now = Instant.now();
    Reference reference = (Reference) browser.getAttribute(ATTRIBUTE);
    OpSession op = reference == null ? null : locked(reference.id());
    boolean fresh =
        reference == null || evidence.authenticatedAt().isAfter(reference.authenticatedAt());
    if (op != null && (!active(op, now) || !op.getUser().getUserId().equals(userId))) {
      if (!fresh) return null;
      if (op.getRevokedAt() == null) {
        op.setRevokedAt(now);
        op.setRevocationReason("REAUTHENTICATED");
        closeBindings(op, "REAUTHENTICATED");
      }
      op = null;
    }
    if (op == null) {
      if (!fresh) return null;
      op = new OpSession();
      op.setUser(currentUser);
      op.setSecurityEpoch(currentUser.getSecurityEpoch());
      if (browser.getAttribute(es.construk.authserver.web.BrowserLabel.ATTRIBUTE)
          instanceof String label) op.setDeviceLabel(label);
    }
    if (fresh) {
      Instant absolute =
          evidence.authenticatedAt().plusSeconds(properties.getOpSessionMaxLifetimeSeconds());
      if (!absolute.isAfter(now)) return null;
      op.setAbsoluteExpiresAt(absolute);
    }
    op.setAuthenticatedAt(evidence.authenticatedAt());
    op.setAuthenticationMethods(String.join(" ", evidence.methods()));
    op.setFactorProof(evidence.factorProof());
    op.setLastSeenAt(now);
    Instant expiry =
        browser.getMaxInactiveInterval() > 0
            ? now.plusSeconds(browser.getMaxInactiveInterval())
            : op.getAbsoluteExpiresAt();
    op.setExpiresAt(
        expiry.isBefore(op.getAbsoluteExpiresAt()) ? expiry : op.getAbsoluteExpiresAt());
    sessions.save(op);
    browser.setAttribute(ATTRIBUTE, new Reference(op.getId(), userId, evidence.authenticatedAt()));
    return op.getId();
  }

  /** Last activity of the browser's OP session, or null; read before {@link #current} refreshes it. */
  @Transactional(readOnly = true)
  public Instant lastSeen(HttpSession browser) {
    Reference reference = (Reference) browser.getAttribute(ATTRIBUTE);
    if (reference == null) return null;
    return sessions.findById(reference.id()).map(OpSession::getLastSeenAt).orElse(null);
  }

  /**
   * The browser takes over an OP session it already had (account chooser): same evidence, no new
   * authentication. The caller has checked that the browser owns the session and that it is live.
   */
  public void adopt(HttpSession browser, OpSession op, String userId) {
    browser.setAttribute(ATTRIBUTE, new Reference(op.getId(), userId, op.getAuthenticatedAt()));
  }

  /** The live OP session with this id for this user, without locking or changing it. */
  @Transactional(readOnly = true)
  public java.util.Optional<OpSession> live(String id, String userId) {
    if (id == null) return java.util.Optional.empty();
    Instant now = Instant.now();
    return sessions
        .findById(id)
        .filter(op -> op.getUser().getUserId().equals(userId) && active(op, now));
  }

  /**
   * Activity in an application signed in through this OP session (a token refresh) keeps the
   * single sign-on alive: its inactivity counts from the last use, not from the last login.
   */
  @Transactional
  public void touch(String id, Instant now) {
    if (id != null) sessions.touch(id, now);
  }

  @Transactional
  public OpClientBinding bind(String sessionId, String userId, Client client) {
    OpSession op = requireActive(sessionId, userId);
    var binding =
        bindings
            .findBySession_IdAndClient_ClientId(sessionId, client.getClientId())
            .orElseGet(
                () -> {
                  var value = new OpClientBinding();
                  value.setSession(op);
                  value.setClient(client);
                  return value;
                });
    if (binding.getRevokedAt() != null) throw new OAuthJsonException("login_required");
    binding.setLastUsedAt(Instant.now());
    return bindings.save(binding);
  }

  /** AR-8: el {@code sid} que lleva el token de identidad de este cliente en esta sesión. */
  @Transactional(readOnly = true)
  public String sid(String sessionId, String clientId) {
    if (sessionId == null || clientId == null) return null;
    return bindings
        .findBySession_IdAndClient_ClientId(sessionId, clientId)
        .map(OpClientBinding::getId)
        .orElse(null);
  }

  @Transactional
  public OpSession requireActive(String id, String userId) {
    if (users.findByUserIdForUpdate(userId).filter(User::isEnabled).isEmpty())
      throw new OAuthJsonException("login_required");
    OpSession op = locked(id);
    if (op == null || !active(op, Instant.now()) || !op.getUser().getUserId().equals(userId))
      throw new OAuthJsonException("login_required");
    return op;
  }

  @Transactional
  public void close(HttpSession browser) {
    if (browser == null) return;
    Reference reference = (Reference) browser.getAttribute(ATTRIBUTE);
    if (reference == null) return;
    if (users.findByUserIdForUpdate(reference.userId()).isEmpty()) return;
    OpSession op = locked(reference.id());
    if (op != null && op.getRevokedAt() == null) {
      op.setRevokedAt(Instant.now());
      op.setRevocationReason("LOGOUT");
      closeBindings(op, "LOGOUT");
    }
    // Keep the reference until HttpSession invalidation: removing it while authentication is
    // still present would let a concurrent request establish a new OP session without a password.
  }

  private OpSession locked(String id) {
    if (entityManager == null) return sessions.findForUpdate(id).orElse(null);
    OpSession op = sessions.findById(id).orElse(null);
    if (op != null) entityManager.refresh(op, LockModeType.PESSIMISTIC_WRITE);
    return op;
  }

  private static boolean active(OpSession op, Instant now) {
    return op.getRevokedAt() == null
        && op.getSecurityEpoch() == op.getUser().getSecurityEpoch()
        && op.getUser().isEnabled()
        && op.getExpiresAt().isAfter(now)
        && op.getAbsoluteExpiresAt().isAfter(now);
  }

  @Transactional
  public OpSession revoke(String id, String userId, String reason) {
    if (users.findByUserIdForUpdate(userId).isEmpty())
      throw new org.springframework.web.server.ResponseStatusException(
          org.springframework.http.HttpStatus.NOT_FOUND);
    OpSession op = locked(id);
    if (op == null || !op.getUser().getUserId().equals(userId))
      throw new org.springframework.web.server.ResponseStatusException(
          org.springframework.http.HttpStatus.NOT_FOUND);
    if (op.getRevokedAt() == null) {
      op.setRevokedAt(Instant.now());
      op.setRevocationReason(reason);
    }
    closeBindings(op, reason);
    return op;
  }

  private void closeBindings(OpSession op, String reason) {
    backchannel.enqueue(op);
    bindings.revokeForSession(op.getId(), op.getRevokedAt(), reason);
  }
}
