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
  public boolean globallyLocked(String userId, boolean mfa) {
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

  /**
   * Records an unverified password failure without changing account-wide lock state. Request
   * throttling is enforced by AuthenticationRateLimitFilter.
   */
  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void onPwdFailure(String username, String clientId, String ip, String ua) {
    if (getApp(clientId) == null) return;
    Optional<User> user = userRepository.findByUsername(username);
    if (user.isEmpty()) return;
    authLoginEventService.logEvent(
        user.get().getUserId(),
        clientId,
        AuthEventKind.PASSWORD.name(),
        false,
        "BAD_PASSWORD",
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

  /** ASVS 6.3.5: tell the owner when the password was right and the second step failed. */
  @org.springframework.beans.factory.annotation.Value(
      "${identity.notifications.second-factor-failed:true}")
  private boolean secondFactorFailureNotice = true;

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

  /**
   * Multiple of the allowed failed passwords, counting every source, after which an account
   * refuses networks it has never seen. Zero or less switches the account-wide guard off.
   */
  @org.springframework.beans.factory.annotation.Value("${identity.password.account-wide-factor:3}")
  private int accountWideFactor = 3;

  /**
   * True when the account has received {@code accountWideFactor} times the allowed failed
   * passwords within the lock window, counting every source, and this request comes from a
   * network that has never signed in for it. The per-source budget alone would let a distributed
   * attacker guess without bound; refusing only unknown networks keeps the owner able to sign in
   * from the places they already use, so the attacker cannot lock them out.
   */
  @Transactional(readOnly = true, isolation = Isolation.READ_COMMITTED)
  public boolean isPwdGuessingBlocked(String userId, String clientId, String ip) {
    var policy = policySvc.forClient(clientId);
    if (accountWideFactor <= 0 || policy.lockPwdMinutes() <= 0 || policy.maxPwdAttempts() <= 0)
      return false;
    long failures =
        authLoginEventService.passwordFailuresSince(
            userId, Instant.now().minus(Duration.ofMinutes(policy.lockPwdMinutes())));
    return failures >= (long) policy.maxPwdAttempts() * accountWideFactor
        && !authLoginEventService.knownNetwork(userId, ip);
  }

  /** Records a passwordless email-code failure without applying account-level MFA lockout. */
  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void onUnauthenticatedMfaFailure(String userId, String clientId, String ip, String ua) {
    if (userId == null || clientId == null || getApp(clientId) == null) return;
    if (userRepository.findById(userId).isEmpty()) return;
    authLoginEventService.logEvent(
        userId,
        clientId,
        AuthEventKind.MFA.name(),
        false,
        "MFA_CODE_MISMATCH",
        ip,
        ua);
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
    // ASVS 6.3.5: right password, failed second step. Once per series, not on every guess.
    if (secondFactorFailureNotice && st.getMfaAttempts() == 1)
      userRepository
          .findById(userId)
          .ifPresent(u -> notifications.secondFactorFailed(u, clientId, ua, Instant.now()));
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

  /** ASVS 6.4.5: days before expiry when a sign-in triggers the reminder; 0 turns it off. */
  @org.springframework.beans.factory.annotation.Value(
      "${identity.notifications.password-expiry-reminder-days:7}")
  private int passwordExpiryReminderDays = 7;

  /**
   * ASVS 6.4.5: after a password sign-in, warn once per password when it expires within the
   * reminder window for this client. Own transaction: a failure here never breaks the sign-in.
   *
   * @return true when a reminder was queued
   */
  @Transactional(propagation = org.springframework.transaction.annotation.Propagation.REQUIRES_NEW)
  public boolean remindPasswordExpiry(String userId, String clientId) {
    if (passwordExpiryReminderDays <= 0) return false;
    var user = userRepository.findById(userId).orElse(null);
    if (user == null || user.getPasswordChangedAt() == null) return false;
    if (TemporaryPasswordSupport.isTemporary(user.getPasswordChangedAt())) return false;
    int maxAge = policySvc.forClient(clientId).pwdMaxAgeDays();
    if (maxAge <= 0) return false;
    Instant expiresAt = user.getPasswordChangedAt().plus(Duration.ofDays(maxAge));
    Instant now = Instant.now();
    if (!expiresAt.isAfter(now)
        || expiresAt.isAfter(now.plus(Duration.ofDays(passwordExpiryReminderDays)))) return false;
    return notifications.passwordExpiring(user, clientId, expiresAt);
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
