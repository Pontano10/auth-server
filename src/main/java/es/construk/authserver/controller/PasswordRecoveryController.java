package es.construk.authserver.controller;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.exception.PasswordReuseNotAllowedException;
import es.construk.authserver.service.*;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.*;
import lombok.RequiredArgsConstructor;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequiredArgsConstructor
public class PasswordRecoveryController {
  private final PasswordRecoveryRequests requests;
  private final PasswordRecoveryService recovery;

  @PostMapping(path = "/password/recovery/request", consumes = "application/x-www-form-urlencoded")
  public String request(@RequestParam String username, HttpServletRequest req) {
    if (req.getQueryString() != null || username.isBlank() || username.length() > 255)
      return "redirect:/recover.html?error=input" + continuation(req);
    requests.enqueue(username.trim());
    return "redirect:/recover.html?requested" + continuation(req);
  }

  @PostMapping(path = "/password/recovery/confirm", consumes = "application/x-www-form-urlencoded")
  public String confirm(
      @RequestParam String credential,
      @RequestParam String newPwd,
      @RequestParam String confirmPwd,
      HttpServletRequest req,
      HttpServletResponse res) {
    if (req.getQueryString() != null)
      return "redirect:/recover.html?error=credential" + continuation(req);
    String userId;
    try {
      userId = recovery.confirm(credential, newPwd, confirmPwd);
    } catch (PasswordReuseNotAllowedException | ResponseStatusException ex) {
      return "redirect:/recover.html?error=policy" + continuation(req);
    }
    if (userId == null) return "redirect:/recover.html?error=credential" + continuation(req);
    clearRecoveredAuthentication(req, res, userId);
    return "redirect:/recover.html?changed" + continuation(req);
  }

  private String continuation(HttpServletRequest req) {
    var flow = PreAuthContext.get(req);
    return flow == null ? "" : "&transaction_id=" + flow.getTransactionId();
  }

  private void clearRecoveredAuthentication(
      HttpServletRequest req, HttpServletResponse res, String userId) {
    var session = req.getSession(false);
    if (session == null) return;
    synchronized (session) {
      try {
        var stored =
            session.getAttribute(
                org.springframework.security.web.context.HttpSessionSecurityContextRepository
                    .SPRING_SECURITY_CONTEXT_KEY);
        var current =
            stored instanceof org.springframework.security.core.context.SecurityContext context
                ? context.getAuthentication()
                : null;
        if (current == null
            || !(current.getPrincipal() instanceof SecurityUser user)
            || !userId.equals(user.getUserId())) return;
        var logout = new SecurityContextLogoutHandler();
        logout.setInvalidateHttpSession(false);
        logout.logout(req, res, current);
        AuthenticationEvidence.clear(session);
        PreAuthContext.requireFreshAuthentication(session);
      } catch (IllegalStateException ex) {
        /* A concurrent logout already invalidated this servlet session. */
      }
    }
  }
}
