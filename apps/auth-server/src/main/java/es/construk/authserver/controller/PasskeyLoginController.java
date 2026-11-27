package es.construk.authserver.controller;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.service.PasskeyService;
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

/**
 * Sign-in with a passkey alone. Off unless `identity.passkeys.passwordless` is set; the password
 * form keeps working either way.
 */
@Controller
@RequiredArgsConstructor
public class PasskeyLoginController {
  private final PasskeyService passkeys;
  private final AccountSecurityService accounts;
  private final UserDetailsService userDetails;
  private final es.construk.authserver.service.LoginMethodPolicyService loginMethods;

  public record Assertion(@NotBlank @Size(max = 65536) String credential) {}

  @GetMapping("/login/passkey/status")
  @ResponseBody
  public Map<String, Boolean> status(HttpServletRequest req) {
    var flow = PreAuthContext.get(req);
    return Map.of("enabled", passkeys.passwordless() && flow != null && offered(flow.getClientId()));
  }

  /** The sign-in methods view of the client may turn the passkey off for its login page. */
  private boolean offered(String clientId) {
    return loginMethods.allowed(clientId, es.construk.authserver.service.LoginMethodPolicyService.PASSKEY);
  }

  @PostMapping("/login/passkey/options")
  @ResponseBody
  public ResponseEntity<?> options(HttpServletRequest req) {
    var session = req.getSession(false);
    var flow = session == null ? null : PreAuthContext.get(req);
    if (flow == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    if (!offered(flow.getClientId())) return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
    synchronized (session) {
      return ResponseEntity.ok(Map.of("publicKey", passkeys.beginLogin(session)));
    }
  }

  @PostMapping("/login/passkey/verify")
  @ResponseBody
  public ResponseEntity<?> verify(
      @Valid @RequestBody Assertion body, HttpServletRequest req, HttpServletResponse res) {
    var session = req.getSession(false);
    var flow = session == null ? null : PreAuthContext.get(req);
    if (flow == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    if (!offered(flow.getClientId())) return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
    synchronized (session) {
      var result = passkeys.finishLogin(session, body.credential(), flow.getTransactionId());
      if (result == null || !accounts.isMfaAllowed(result.userId(), flow.getClientId()))
        return denied();
      var user = (SecurityUser) userDetails.loadUserByUsername(result.username());
      // Fresh session id against fixation, then the same context the password form would store.
      req.changeSessionId();
      var context = SecurityContextHolder.createEmptyContext();
      context.setAuthentication(
          UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities()));
      SecurityContextHolder.setContext(context);
      new HttpSessionSecurityContextRepository().saveContext(context, req, res);
      session.setAttribute(BrowserLabel.ATTRIBUTE, BrowserLabel.of(AuthHandlers.ua(req)));
      flow.authenticatedAs(session, user.getUserId());
      AuthenticationEvidence.passkey(
          session, user.getSecurityEpoch(), flow.getClientId(), result.proof());
      return ResponseEntity.ok(Map.of("continue", req.getContextPath() + flow.continuation()));
    }
  }

  private static ResponseEntity<?> denied() {
    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
  }
}
