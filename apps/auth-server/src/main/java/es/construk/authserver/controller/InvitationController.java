package es.construk.authserver.controller;

import es.construk.authserver.service.InvitationService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import jakarta.servlet.http.HttpServletRequest;

/** Public end of an invitation: the form on invitation.html posts here. */
@Controller
@RequiredArgsConstructor
public class InvitationController {
  private final InvitationService invitations;

  @PostMapping(path = "/invitation/accept", consumes = "application/x-www-form-urlencoded")
  public String accept(
      @RequestParam String credential,
      @RequestParam String username,
      @RequestParam String newPwd,
      @RequestParam String confirmPwd,
      HttpServletRequest req) {
    if (req.getQueryString() != null) return "redirect:/invitation.html?error=credential";
    return switch (invitations.accept(credential, username, newPwd, confirmPwd)) {
      case CREATED -> "redirect:/invitation.html?created";
      case USERNAME -> "redirect:/invitation.html?error=username";
      case PASSWORD -> "redirect:/invitation.html?error=password";
      case INVALID -> "redirect:/invitation.html?error=credential";
    };
  }
}
