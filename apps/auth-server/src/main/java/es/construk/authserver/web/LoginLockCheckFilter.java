package es.construk.authserver.web;

import es.construk.authserver.exception.UnknownClientException;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.security.SecurityPolicyService;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Autowired;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Slf4j
public class LoginLockCheckFilter extends OncePerRequestFilter {
  private final AccountSecurityService accSec;
  private final SecurityPolicyService policySvc;
  private final UserRepository userRepository;
  private final ClientRepository clientRepository;
  private final RateLimitStore rateLimits;
  private final SharedStateKeyHasher keys;
  private final es.construk.authserver.service.LoginMethodPolicyService loginMethods;

  @Autowired
  public LoginLockCheckFilter(
      AccountSecurityService accSec, SecurityPolicyService policySvc,
      UserRepository userRepository, ClientRepository clientRepository,
      RateLimitStore rateLimits, SharedStateKeyHasher keys,
      es.construk.authserver.service.LoginMethodPolicyService loginMethods) {
    this.loginMethods = loginMethods;
    this.accSec = accSec;
    this.policySvc = policySvc;
    this.userRepository = userRepository;
    this.clientRepository = clientRepository;
    this.rateLimits = rateLimits;
    this.keys = keys;
  }

  LoginLockCheckFilter(AccountSecurityService accSec, SecurityPolicyService policySvc,
      UserRepository userRepository, ClientRepository clientRepository) {
    this(accSec, policySvc, userRepository, clientRepository, null, null, null);
  }

  /**
   * Bucket of failed passwords for one username from one address in one client. Every attempt is
   * charged before the password is checked, and a successful sign-in clears it (AuthHandlers).
   */
  static String passwordBucket(
      SharedStateKeyHasher keys, String username, String remoteAddress, String clientId) {
    return keys.rateLimitKey(
        "password-policy:"
            + username.toLowerCase(java.util.Locale.ROOT)
            + ":"
            + ClientAddressKey.of(remoteAddress)
            + ":"
            + clientId);
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest req) {
    return !("/login".equals(req.getServletPath()) && "POST".equalsIgnoreCase(req.getMethod()));
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws java.io.IOException, ServletException {
    var flow = PreAuthContext.get(req);
    String[] usernames = req.getParameterValues("username");
    String[] passwords = req.getParameterValues("password");
    if (flow == null
        || usernames == null
        || usernames.length != 1
        || usernames[0] == null
        || usernames[0].isBlank()
        || usernames[0].length() > 255) {
      LoginResponses.failure(req, res, flow, "session");
      return;
    }
    if (passwords == null || passwords.length != 1 || passwords[0] == null) {
      LoginResponses.failure(req, res, flow, "session");
      return;
    }
    try {
      if (!clientRepository.existsById(flow.getClientId())) {
        PreAuthContext.complete(req.getSession(false), flow);
        LoginResponses.failure(req, res, null, "session");
        return;
      }
      // The sign-in methods view may leave a client without the password form.
      if (loginMethods != null
          && !loginMethods.allowed(
              flow.getClientId(), es.construk.authserver.service.LoginMethodPolicyService.PASSWORD)) {
        LoginResponses.failure(req, res, flow, "method");
        return;
      }
      String username = AuthHandlers.username(req);
      if (rateLimits != null) {
        var policy = policySvc.forClient(flow.getClientId());
        if (policy.lockPwdMinutes() > 0) {
          var key = passwordBucket(keys, username, req.getRemoteAddr(), flow.getClientId());
          var decision = rateLimits.check(
              key, policy.maxPwdAttempts(), Duration.ofMinutes(policy.lockPwdMinutes()));
          if (!decision.allowed()) {
            es.construk.authserver.ops.AuthMetrics.rateLimited("/login");
            res.setStatus(429);
            res.setHeader("Retry-After", Long.toString(Math.max(1, decision.retryAfterSeconds())));
            res.setContentType("application/json");
            res.getWriter().write("{\"error\":\"temporarily_unavailable\"}");
            return;
          }
        }
      }
      var user = userRepository.findByUsername(username);
      if (user.isPresent()) {
        String userId = user.get().getUserId();
        // Besides the per-source budget above, an account that is being guessed from many
        // sources refuses networks that have never signed in for it; known networks keep working.
        boolean passwordAllowed =
            accSec.isPwdAllowed(userId, flow.getClientId())
                && !accSec.isPwdGuessingBlocked(userId, flow.getClientId(), req.getRemoteAddr());
        boolean mfaAllowed = accSec.isMfaAllowed(userId, flow.getClientId());
        if (!passwordAllowed || !mfaAllowed) {
          var policy = policySvc.forClient(flow.getClientId());
          String contact = policy.contactEmail() == null ? "" : policy.contactEmail();
          res.sendRedirect(
              req.getContextPath()
                  + flow.page("login.html")
                  + "&locked="
                  + (passwordAllowed ? "mfa" : "pwd")
                  + (accSec.globallyLocked(userId, passwordAllowed) ? "&scope=all" : "")
                  + "&contact="
                  + java.net.URLEncoder.encode(contact, StandardCharsets.UTF_8));
          return;
        }
      }
    } catch (UnknownClientException e) {
      PreAuthContext.complete(req.getSession(false), flow);
      LoginResponses.failure(req, res, null, "session");
      return;
    } catch (DataAccessException e) {
      log.warn("Login security checks unavailable ({})", e.getClass().getSimpleName());
      LoginResponses.unavailable(res);
      return;
    }
    chain.doFilter(req, res);
  }
}
