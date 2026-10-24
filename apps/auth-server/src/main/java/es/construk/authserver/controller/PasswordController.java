package es.construk.authserver.controller;

import es.construk.authserver.exception.PasswordReuseNotAllowedException;
import es.construk.authserver.service.UserService;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequiredArgsConstructor
public class PasswordController {
  private final UserService userService;

  @PostMapping("/password/change")
  public String change(
      @RequestParam String oldPwd,
      @RequestParam String newPwd,
      HttpServletRequest req,
      HttpServletResponse res,
      Authentication auth) {
    var session = req.getSession(false);
    if (session == null) return "redirect:/login.html?error=session";
    synchronized (session) {
      var flow = PreAuthContext.authenticated(req);
      if (flow == null) return "redirect:/login.html?error=session";
      try {
        if (!userService.changePassword(flow.getUserId(), flow.getClientId(), oldPwd, newPwd)) {
          return "redirect:" + flow.page("password.html") + "&error=bad_old_pwd";
        }
      } catch (PasswordReuseNotAllowedException | ResponseStatusException ex) {
        return "redirect:" + flow.page("password.html") + "&error=policy";
      }
      var logout = new SecurityContextLogoutHandler();
      logout.setInvalidateHttpSession(false);
      logout.logout(req, res, auth);
      AuthenticationEvidence.clear(session);
      PreAuthContext.requireFreshAuthentication(session);
      return "redirect:" + flow.page("login.html") + "&changed";
    }
  }
}
