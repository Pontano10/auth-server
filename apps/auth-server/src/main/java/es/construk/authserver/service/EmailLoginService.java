package es.construk.authserver.service;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.EmailLoginOverrideRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.authserver.web.FlowSession;
import jakarta.servlet.http.HttpSession;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Passwordless sign-in by e-mail code (P2.6), switched on and off by a superadmin (global policy). The code counts as a single, weak factor: it never
 * satisfies a second-factor requirement, never applies to administrative accounts and never to an
 * account whose only second factor is that same mailbox. Requests always look the same to the
 * caller, whether or not the account exists or is eligible.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EmailLoginService {
  // "mfa." so that fresh authentication wipes the challenge together with the other factor state.
  static final String ATTR_ID = "mfa.login.id";
  static final String ATTR_USER = "mfa.login.user";
  static final String ATTR_EXP = "mfa.login.exp";
  static final String ATTR_ATTEMPTS = "mfa.login.attempts";
  static final String ATTR_LAST = "mfa.login.last";
  static final Duration LIFETIME = Duration.ofMinutes(10);
  static final Duration COOLDOWN = Duration.ofSeconds(30);
  static final int MAX_ATTEMPTS = 5;

  private final GlobalSecurityPolicyRepository policy;
  private final UserRepository users;
  private final PrivilegedAccounts privileged;
  private final IdentityMailService mail;
  private final MfaPolicyService mfaPolicy;
  private final AccountSecurityService accounts;
  private final AuditLogService audit;
  private final EmailLoginOverrideRepository overrides;
  private final ClientRepository clients;

  public boolean enabled() {
    return policy.findById((short) 1).map(p -> p.isEmailLoginEnabled()).orElse(false);
  }

  /**
   * Whether this client's login page offers the code. The global switch is the master; below it the
   * client value wins over the application value, and with none set the login stays on.
   */
  @Transactional(readOnly = true)
  public boolean enabledFor(String clientId) {
    if (!enabled()) return false;
    if (clientId == null) return false;
    var client = clients.findById(clientId).orElse(null);
    if (client == null) return false;
    return overrides
        .findById(AdminEmailLoginService.key("client", clientId))
        .or(() -> overrides.findById(AdminEmailLoginService.key("app", client.getApp().getCode())))
        .map(o -> o.isEnabled())
        .orElse(true);
  }

  /** Sends a code when the identifier names an eligible account; says nothing either way. */
  public void request(HttpSession factor, String clientId, String identifier) {
    synchronized (FlowSession.lock(factor)) {
      Instant last = (Instant) factor.getAttribute(ATTR_LAST);
      if (last != null && last.plus(COOLDOWN).isAfter(Instant.now())) return;
      factor.setAttribute(ATTR_LAST, Instant.now());
      User user = find(identifier);
      if (user == null || !eligible(user, clientId)) return;
      Instant exp = Instant.now().plus(LIFETIME);
      try {
        String id = mail.createLoginCode(user.getUserId(), user.getEmail(), exp, clientId);
        if (id == null) return;
        clear(factor);
        factor.setAttribute(ATTR_ID, id);
        factor.setAttribute(ATTR_USER, user.getUserId());
        factor.setAttribute(ATTR_EXP, exp);
        factor.setAttribute(ATTR_ATTEMPTS, 0);
      } catch (RuntimeException ex) {
        log.warn("Could not queue the e-mail login code ({})", ex.getClass().getSimpleName());
      }
    }
  }

  /** The user id when the code is right, otherwise null; a wrong code counts as a failed factor. */
  public String verify(HttpSession factor, String clientId, String input, String ip, String ua) {
    synchronized (FlowSession.lock(factor)) {
      String id = (String) factor.getAttribute(ATTR_ID);
      String userId = (String) factor.getAttribute(ATTR_USER);
      Instant exp = (Instant) factor.getAttribute(ATTR_EXP);
      Integer attempts = (Integer) factor.getAttribute(ATTR_ATTEMPTS);
      if (id == null || userId == null || exp == null || attempts == null) return null;
      if (!exp.isAfter(Instant.now()) || attempts >= MAX_ATTEMPTS) {
        clear(factor);
        return null;
      }
      String code = input == null ? "" : input.strip();
      if (!mail.verifyLoginCode(id, userId, code)) {
        accounts.onUnauthenticatedMfaFailure(userId, clientId, ip, ua);
        if (attempts + 1 >= MAX_ATTEMPTS) clear(factor);
        else factor.setAttribute(ATTR_ATTEMPTS, attempts + 1);
        return null;
      }
      factor.removeAttribute(ATTR_ID);
      clear(factor);
      User user = users.findById(userId).orElse(null);
      if (user == null || !eligible(user, clientId)) return null;
      audit.record("EMAIL_LOGIN", "USER", userId, null, null);
      return userId;
    }
  }

  /** Login name of an account that just proved its code. */
  public String usernameOf(String userId) {
    return users.findById(userId).map(User::getUsername).orElseThrow();
  }

  private User find(String identifier) {
    if (identifier == null) return null;
    String value = identifier.strip();
    if (value.isEmpty() || value.length() > 254) return null;
    return (value.contains("@")
            ? users.findByEmail(value.toLowerCase(Locale.ROOT))
            : users.findByUsername(value))
        .orElse(null);
  }

  boolean eligible(User user, String clientId) {
    String userId = user.getUserId();
    if (!user.isEnabled()
        || !user.isEmailVerified()
        || !IdentityMailService.mailbox(user.getEmail())
        || privileged.isPrivileged(userId)
        || !accounts.isMfaAllowed(userId, clientId)) return false;
    try {
      // The mailbox must not be asked again as the second factor of this very sign-in.
      return !mfaPolicy.isMfaRequired(userId, clientId)
          || mfaPolicy.preferredMethod(userId, clientId) != MfaMethod.EMAIL_CODE;
    } catch (RuntimeException ex) {
      return false;
    }
  }

  private void clear(HttpSession factor) {
    mail.cancel((String) factor.getAttribute(ATTR_ID));
    factor.removeAttribute(ATTR_ID);
    factor.removeAttribute(ATTR_USER);
    factor.removeAttribute(ATTR_EXP);
    factor.removeAttribute(ATTR_ATTEMPTS);
  }
}
