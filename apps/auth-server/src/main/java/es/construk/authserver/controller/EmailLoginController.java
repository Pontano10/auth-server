package es.construk.authserver.controller;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.service.EmailLoginService;
import es.construk.authserver.web.AuthHandlers;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.BrowserLabel;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;

/** Sign-in with a code sent by e-mail. Off unless the global policy flag `emailLoginEnabled` is set. */
@Controller
@RequiredArgsConstructor
public class EmailLoginController {
  private final EmailLoginService login;
  private final UserDetailsService userDetails;

  public record Identifier(@NotBlank @Size(max = 254) String identifier) {}

  public record Code(@NotBlank @Size(max = 32) String code) {}

  @GetMapping("/login/email/status")
  @ResponseBody
  public Map<String, Boolean> status(HttpServletRequest req) {
    var flow = PreAuthContext.get(req);
    return Map.of("enabled", flow != null && login.enabledFor(flow.getClientId()));
  }

  /** Always the same answer for an unknown, ineligible or eligible account. */
  @PostMapping("/login/email/request")
  @ResponseBody
  public ResponseEntity<?> request(@Valid @RequestBody Identifier body, HttpServletRequest req) {
    var session = req.getSession(false);
    var flow = session == null ? null : PreAuthContext.get(req);
    if (flow == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    if (!login.enabledFor(flow.getClientId())) return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
    synchronized (session) {
      login.request(flow.factorSession(session), flow.getClientId(), body.identifier());
    }
    return ResponseEntity.ok(Map.of("sent", true));
  }

  @PostMapping("/login/email/verify")
  @ResponseBody
  public ResponseEntity<?> verify(
      @Valid @RequestBody Code body, HttpServletRequest req, HttpServletResponse res) {
    var session = req.getSession(false);
    var flow = session == null ? null : PreAuthContext.get(req);
    if (flow == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    if (!login.enabledFor(flow.getClientId())) return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
    synchronized (session) {
      String userId =
          login.verify(
              flow.factorSession(session),
              flow.getClientId(),
              body.code(),
              req.getRemoteAddr(),
              AuthHandlers.ua(req));
      if (userId == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
      var user = (SecurityUser) userDetails.loadUserByUsername(login.usernameOf(userId));
      req.changeSessionId();
      var context = SecurityContextHolder.createEmptyContext();
      context.setAuthentication(
          UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities()));
      SecurityContextHolder.setContext(context);
      new HttpSessionSecurityContextRepository().saveContext(context, req, res);
      session.setAttribute(BrowserLabel.ATTRIBUTE, BrowserLabel.of(AuthHandlers.ua(req)));
      flow.authenticatedAs(session, user.getUserId());
      AuthenticationEvidence.emailCode(session, user.getSecurityEpoch(), flow.getClientId());
      return ResponseEntity.ok(Map.of("continue", req.getContextPath() + flow.continuation()));
    }
  }
}
