package es.construk.authserver.web;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.exception.PasswordExpiredException;
import es.construk.authserver.exception.UnknownClientException;
import es.construk.authserver.security.AccountSecurityService;
import jakarta.servlet.http.*;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.*;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.stereotype.Component;

@Component
@Slf4j
public class AuthHandlers implements AuthenticationSuccessHandler, AuthenticationFailureHandler {
  private final AccountSecurityService accSec;
  private final RateLimitStore rateLimits;
  private final SharedStateKeyHasher keys;

  @Autowired
  public AuthHandlers(
      AccountSecurityService accSec, RateLimitStore rateLimits, SharedStateKeyHasher keys) {
    this.accSec = accSec;
    this.rateLimits = rateLimits;
    this.keys = keys;
  }

  AuthHandlers(AccountSecurityService accSec) {
    this(accSec, null, null);
  }

  @Override
  public void onAuthenticationSuccess(
      HttpServletRequest req, HttpServletResponse res, Authentication auth)
      throws java.io.IOException {
    var flow = PreAuthContext.get(req);
    if (flow == null) {
      new SecurityContextLogoutHandler().logout(req, res, auth);
      LoginResponses.failure(req, res, null, "session");
      return;
    }
    String userId =
        auth.getPrincipal() instanceof SecurityUser user ? user.getUserId() : auth.getName();
    boolean passwordExpired = false;
    try {
      accSec.onPwdSuccess(userId, flow.getClientId(), ip(req), ua(req));
      // The per-source password budget counts failures: a correct password clears it, so
      // signing in repeatedly from one place is never throttled as if it were guessing.
      String username = username(req);
      if (rateLimits != null && username != null && !username.isBlank())
        rateLimits.reset(
            LoginLockCheckFilter.passwordBucket(keys, username, ip(req), flow.getClientId()));
      req.getSession().setAttribute(BrowserLabel.ATTRIBUTE, BrowserLabel.of(ua(req)));
      try {
        accSec.enforcePasswordAgeOrThrow(userId, flow.getClientId());
      } catch (PasswordExpiredException e) {
        passwordExpired = true;
      }
      if (!passwordExpired) remindPasswordExpiry(userId, flow.getClientId());
    } catch (UnknownClientException e) {
      new SecurityContextLogoutHandler().logout(req, res, auth);
      LoginResponses.failure(req, res, null, "session");
      return;
    } catch (DataAccessException e) {
      log.warn("Password success checks unavailable ({})", e.getClass().getSimpleName());
      new SecurityContextLogoutHandler().logout(req, res, auth);
      LoginResponses.unavailable(res);
      return;
    }
    var session = req.getSession();
    synchronized (session) {
      if (PreAuthContext.get(req) != flow) {
        new SecurityContextLogoutHandler().logout(req, res, auth);
        LoginResponses.failure(req, res, null, "session");
        return;
      }
      flow.authenticatedAs(session, userId);
      AuthenticationEvidence.password(
          session,
          auth.getPrincipal() instanceof SecurityUser user ? user.getSecurityEpoch() : 0,
          flow.getClientId());
    }
    res.sendRedirect(
        req.getContextPath()
            + (passwordExpired ? flow.page("password.html") + "&expired" : flow.continuation()));
  }

  @Override
  public void onAuthenticationFailure(
      HttpServletRequest req, HttpServletResponse res, AuthenticationException error)
      throws java.io.IOException {
    var flow = PreAuthContext.get(req);
    String username = username(req);
    if (flow != null && username != null && !username.isBlank()) {
      try {
        accSec.onPwdFailure(username, flow.getClientId(), ip(req), ua(req));
      } catch (UnknownClientException e) {
        PreAuthContext.complete(req.getSession(false), flow);
        LoginResponses.failure(req, res, null, "session");
        return;
      } catch (DataAccessException e) {
        log.warn("Password failure checks unavailable ({})", e.getClass().getSimpleName());
        LoginResponses.unavailable(res);
        return;
      }
    }
    if (error
        instanceof org.springframework.security.authentication.AuthenticationServiceException) {
      log.warn("Password authentication provider unavailable");
      LoginResponses.unavailable(res);
      return;
    }
    LoginResponses.failure(req, res, flow, "credentials");
  }

  public static String ip(HttpServletRequest req) {
    return req.getRemoteAddr();
  }

  /** Match the username normalization performed by Spring's form authentication filter. */
  static String username(HttpServletRequest req) {
    String value = req.getParameter("username");
    return value == null ? null : value.trim();
  }

  /** ASVS 6.4.5 reminder; best effort, the sign-in goes on whatever happens. */
  private void remindPasswordExpiry(String userId, String clientId) {
    try {
      accSec.remindPasswordExpiry(userId, clientId);
    } catch (RuntimeException e) {
      log.debug("Password expiry reminder skipped ({})", e.getClass().getSimpleName());
    }
  }

  public static String ua(HttpServletRequest req) {
    return req.getHeader("User-Agent");
  }
}
