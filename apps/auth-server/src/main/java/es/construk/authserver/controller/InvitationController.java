package es.construk.authserver.controller;

import es.construk.authserver.service.InvitationService;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import jakarta.servlet.http.HttpServletRequest;

/** Public end of an invitation: the form on invitation.html posts here. */
@Controller
@RequiredArgsConstructor
public class InvitationController {
  private final InvitationService invitations;

  /**
   * The page sends the form with fetch and asks for JSON, so a rejected username or password is
   * corrected in place: the secret of the link lives only in that page and a redirect would lose
   * it. A plain form post (no script) still gets the redirects.
   */
  @PostMapping(path = "/invitation/accept", consumes = "application/x-www-form-urlencoded")
  public Object accept(
      @RequestParam String credential,
      @RequestParam String username,
      @RequestParam String newPwd,
      @RequestParam String confirmPwd,
      HttpServletRequest req) {
    boolean json = MediaType.APPLICATION_JSON_VALUE.equals(req.getHeader("Accept"));
    String outcome =
        req.getQueryString() != null
            ? "credential"
            : switch (invitations.accept(credential, username, newPwd, confirmPwd)) {
              case CREATED -> "created";
              case USERNAME -> "username";
              case PASSWORD -> "password";
              case INVALID -> "credential";
            };
    if (!json)
      return "redirect:/invitation.html?" + (outcome.equals("created") ? "created" : "error=" + outcome);
    return ResponseEntity.status(
            outcome.equals("created") ? HttpStatus.OK : HttpStatus.UNPROCESSABLE_ENTITY)
        .cacheControl(CacheControl.noStore())
        .contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("outcome", outcome));
  }
}
