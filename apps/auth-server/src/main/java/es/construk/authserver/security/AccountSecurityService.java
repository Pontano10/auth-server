package es.construk.authserver.security;

import es.construk.authserver.exception.PasswordExpiredException;
import es.construk.authserver.exception.PasswordReuseNotAllowedException;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AccountSecurityService {

  private final UserAppStateRepository stateRepo; // JPA -> oidc_user_app_state
  private final PasswordHistoryService passwordHistoryService;
  private final SecurityPolicyService policySvc;
  private final AuthLoginEventService authLoginEventService;
  private final IdentityMailService notifications;
  private final ClientRepository clientRepository;
  private final UserRepository userRepository;

  // ===== PASSWORD FLOW =====
  @Transactional
  public boolean isPwdAllowed(String userId, String clientId) {
    App app = getApp(clientId);
    if (app == null) return false;
    var st = stateRepo.findById(new UserAppKey(userId, app.getId())).orElse(null);
    return (st == null
            || st.getLockPwdUntil() == null
            || !st.getLockPwdUntil().isAfter(Instant.now()))
        && !globallyLocked(userId, false);
  }

  /** True while the cross-application lock of the user is active. */
  private boolean globallyLocked(String userId, boolean mfa) {
    return userRepository
        .findById(userId)
        .map(u -> mfa ? u.getGlobalLockMfaUntil() : u.getGlobalLockPwdUntil())
        .filter(until -> until.isAfter(Instant.now()))
        .isPresent();
  }

  private App getApp(String clientId) {
    Optional<Client> client = clientRepository.findById(clientId);
    return client.map(Client::getApp).orElse(null);
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void onPwdFailure(String username, String clientId, String ip, String ua) {
    var pol = policySvc.forClient(clientId);
    App app = getApp(clientId);
    if (app == null) return;
    Optional<User> user = userRepository.findByUsername(username);
    if (user.isEmpty()) return;
    String userId = user.get().getUserId();
    userRepository.findByUserIdForUpdate(userId);
    var st =
        stateRepo
            .findById(new UserAppKey(userId, app.getId()))
            .orElseGet(() -> stateRepo.save(newState(userId, app.getId())));

    if (st.getLockPwdUntil() != null) {
      if (st.getLockPwdUntil().isAfter(Instant.now())) return;
      st.setPwdAttempts(0);
      st.setLockPwdUntil(null);
    }
    st.setPwdAttempts(st.getPwdAttempts() + 1);
    if (st.getPwdAttempts() >= pol.maxPwdAttempts()) {
      st.setLockPwdUntil(Instant.now().plus(Duration.ofMinutes(pol.lockPwdMinutes())));
      notifications.locked(clientId, userId, AuthEventKind.PASSWORD.name(), st.getLockPwdUntil());
    }
    boolean globalLock = bumpGlobal(userId, pol.lockPwdMinutes(), false);
    stateRepo.save(st);
    authLoginEventService.logEvent(
        userId,
        clientId,
        AuthEventKind.PASSWORD.name(),
        false,
        st.getLockPwdUntil() != null || globalLock ? "LOCKED" : "BAD_PASSWORD",
        ip,
        ua);
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void onPwdSuccess(String userId, String clientId, String ip, String ua) {
    userRepository.findByUserIdForUpdate(userId);
    App app = getApp(clientId);
    if (app == null) return;
    var st =
        stateRepo
            .findById(new UserAppKey(userId, app.getId()))
            .orElseGet(() -> stateRepo.save(newState(userId, app.getId())));
    st.setPwdAttempts(0);
    st.setLockPwdUntil(null);
    resetGlobal(userId, false);
    stateRepo.save(st);
    authLoginEventService.logEvent(
        userId, clientId, AuthEventKind.PASSWORD.name(), true, null, ip, ua);
  }

  // ===== MFA FLOW =====
  @Transactional
  public boolean isMfaAllowed(String userId, String clientId) {
    App app = getApp(clientId);
    if (app == null) return false;
    var st = stateRepo.findById(new UserAppKey(userId, app.getId())).orElse(null);
    return (st == null
            || st.getLockMfaUntil() == null
            || !st.getLockMfaUntil().isAfter(Instant.now()))
        && !globallyLocked(userId, true);
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void onMfaFailure(String userId, String clientId, String ip, String ua) {
    userRepository.findByUserIdForUpdate(userId);
    var pol = policySvc.forClient(clientId);
    App app = getApp(clientId);
    if (app == null) return;
    var st =
        stateRepo
            .findById(new UserAppKey(userId, app.getId()))
            .orElseGet(() -> stateRepo.save(newState(userId, app.getId())));

    if (st.getLockMfaUntil() != null) {
      if (st.getLockMfaUntil().isAfter(Instant.now())) return;
      st.setMfaAttempts(0);
      st.setLockMfaUntil(null);
    }
    st.setMfaAttempts(st.getMfaAttempts() + 1);
    if (st.getMfaAttempts() >= pol.maxMfaAttempts()) {
      st.setLockMfaUntil(Instant.now().plus(Duration.ofMinutes(pol.lockMfaMinutes())));
      notifications.locked(clientId, userId, AuthEventKind.MFA.name(), st.getLockMfaUntil());
    }
    boolean globalLock = bumpGlobal(userId, pol.lockMfaMinutes(), true);
    stateRepo.save(st);
    authLoginEventService.logEvent(
        userId,
        clientId,
        AuthEventKind.MFA.name(),
        false,
        st.getLockMfaUntil() != null || globalLock ? "LOCKED" : "MFA_CODE_MISMATCH",
        ip,
        ua);
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void onMfaSuccess(String userId, String clientId, String ip, String ua) {
    userRepository.findByUserIdForUpdate(userId);
    App app = getApp(clientId);
    if (app == null) return;
    var st =
        stateRepo
            .findById(new UserAppKey(userId, app.getId()))
            .orElseGet(() -> stateRepo.save(newState(userId, app.getId())));
    st.setMfaAttempts(0);
    st.setLockMfaUntil(null);
    st.setLastSuccessAt(Instant.now());
    resetGlobal(userId, true);
    stateRepo.save(st);
    authLoginEventService.logEvent(userId, clientId, AuthEventKind.MFA.name(), true, null, ip, ua);
  }

  // ===== CONTADOR GLOBAL (entre aplicaciones) =====
  /**
   * Counts a failure against the user whatever the application, so spreading guesses over several
   * applications does not dodge the per-app limits. The cap is the global maximum of attempts
   * (guardrail); the lockout lasts as long as the one of the application where it trips. Returns
   * true when this failure starts a global lock. Called with the user row already locked.
   */
  private boolean bumpGlobal(String userId, int lockMinutes, boolean mfa) {
    var user = userRepository.findById(userId).orElse(null);
    if (user == null) return false;
    Instant now = Instant.now();
    Instant until = mfa ? user.getGlobalLockMfaUntil() : user.getGlobalLockPwdUntil();
    int attempts = mfa ? user.getGlobalMfaAttempts() : user.getGlobalPwdAttempts();
    if (until != null) {
      if (until.isAfter(now)) return false;
      attempts = 0;
      until = null;
    }
    attempts++;
    boolean lock = attempts >= policySvc.guardrails().attemptsMax();
    if (lock) until = now.plus(Duration.ofMinutes(lockMinutes));
    if (mfa) {
      user.setGlobalMfaAttempts(attempts);
      user.setGlobalLockMfaUntil(until);
    } else {
      user.setGlobalPwdAttempts(attempts);
      user.setGlobalLockPwdUntil(until);
    }
    userRepository.save(user);
    return lock;
  }

  private void resetGlobal(String userId, boolean mfa) {
    userRepository
        .findById(userId)
        .ifPresent(
            user -> {
              if (mfa) {
                user.setGlobalMfaAttempts(0);
                user.setGlobalLockMfaUntil(null);
              } else {
                user.setGlobalPwdAttempts(0);
                user.setGlobalLockPwdUntil(null);
              }
              userRepository.save(user);
            });
  }

  // ===== EXPIRACIÓN & HISTORIAL =====
  public void enforcePasswordAgeOrThrow(String userId, String clientId) {
    var user = userRepository.findById(userId).orElse(null);
    if (user == null || user.getPasswordChangedAt() == null) return;
    // Temporary password must always force change on first login.
    if (TemporaryPasswordSupport.isTemporary(user.getPasswordChangedAt()))
      throw new PasswordExpiredException();
    var pol = policySvc.forClient(clientId);
    if (pol.pwdMaxAgeDays() <= 0) return;
    if (!user.getPasswordChangedAt()
        .plus(Duration.ofDays(pol.pwdMaxAgeDays()))
        .isAfter(Instant.now())) throw new PasswordExpiredException();
  }

  /** Validar que la nueva contraseña NO está en el historial reciente (tamaño según política). */
  public void validateNewPasswordAgainstHistory(
      String userId, String clientId, String rawPassword, PasswordEncoder encoder) {
    // The password is unique per user, so the history rule is always the global one whatever the
    // client; a null client is reserved for identity-wide recovery.
    var pol = policySvc.globalDefaults();
    var current = userRepository.findById(userId).orElseThrow();
    if (current.getPasswordHash() != null
        && encoder.matches(rawPassword, current.getPasswordHash()))
      throw new PasswordReuseNotAllowedException();
    var last = passwordHistoryService.recent(userId, pol.pwdHistorySize());
    boolean reused = last.stream().anyMatch(h -> encoder.matches(rawPassword, h.getPasswordHash()));
    if (reused) throw new PasswordReuseNotAllowedException();
  }

  // ===== Helpers =====
  private static UserAppState newState(String uid, long appId) {
    var st = new UserAppState();
    UserAppKey key = new UserAppKey(uid, appId);
    st.setId(key);
    st.setPwdAttempts(0);
    st.setMfaAttempts(0);
    return st;
  }
}
