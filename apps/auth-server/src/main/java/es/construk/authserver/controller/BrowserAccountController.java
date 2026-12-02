package es.construk.authserver.controller;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.service.BrowserAccountService;
import es.construk.authserver.service.OpSessionManager;
import es.construk.authserver.web.AuthHandlers;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.BrowserLabel;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Account chooser of the login page (Google-style): the accounts that signed in on this browser,
 * one click to continue while their session is alive, the password again when it has ended.
 */
@RestController
@RequiredArgsConstructor
public class BrowserAccountController {
  private final BrowserAccountService accounts;
  private final OpSessionManager opSessions;
  private final UserDetailsService userDetails;

  public record Choice(@NotBlank @Size(max = 36) String account) {}

  /** Cards of this browser for the login transaction; empty outside a sign-in. */
  @GetMapping("/login/accounts")
  public ResponseEntity<Map<String, Object>> list(HttpServletRequest req) {
    var flow = PreAuthContext.get(req);
    List<BrowserAccountService.Card> cards =
        flow == null ? List.of() : accounts.list(req, flow.getClientId());
    boolean resumable = flow != null && flow.resumable();
    return ResponseEntity.ok()
        .cacheControl(CacheControl.noStore())
        .body(
            Map.of(
                "resumable",
                resumable,
                "accounts",
                cards.stream()
                    .map(
                        c ->
                            Map.of(
                                "id", c.id(),
                                "name", c.name(),
                                "username", c.username(),
                                "initials", c.initials(),
                                "photo", c.photo(),
                                "signedIn", c.signedIn() && resumable))
                    .toList()));
  }

  /** Picture of a card of this browser, served from this origin so the page CSP stays 'self'. */
  @GetMapping("/login/accounts/photo")
  public ResponseEntity<byte[]> photo(
      @org.springframework.web.bind.annotation.RequestParam String account, HttpServletRequest req) {
    if (account.length() > 36) return ResponseEntity.notFound().build();
    return accounts
        .photo(req, account)
        .map(
            p ->
                ResponseEntity.ok()
                    .cacheControl(CacheControl.noStore())
                    .contentType(org.springframework.http.MediaType.parseMediaType(p.contentType()))
                    .body(p.data()))
        .orElseGet(() -> ResponseEntity.notFound().build());
  }

  /**
   * Continues the sign-in as a card whose session is alive. 409 when the person has to type the
   * password (session ended, application limits, or the application asked for a fresh sign-in).
   */
  @PostMapping("/login/accounts/continue")
  public ResponseEntity<?> resume(
      @Valid @RequestBody Choice body, HttpServletRequest req, HttpServletResponse res) {
    var session = req.getSession(false);
    var flow = session == null ? null : PreAuthContext.get(req);
    if (flow == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    if (!flow.resumable()) return ResponseEntity.status(HttpStatus.CONFLICT).build();
    synchronized (session) {
      var resumed = accounts.resume(req, body.account(), flow.getClientId()).orElse(null);
      if (resumed == null) return ResponseEntity.status(HttpStatus.CONFLICT).build();
      var op = resumed.session();
      SecurityUser user;
      try {
        user = (SecurityUser) userDetails.loadUserByUsername(resumed.username());
      } catch (UsernameNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT).build();
      }
      if (user.getSecurityEpoch() != op.getSecurityEpoch() || !user.isEnabled())
        return ResponseEntity.status(HttpStatus.CONFLICT).build();
      req.changeSessionId();
      var context = SecurityContextHolder.createEmptyContext();
      context.setAuthentication(
          UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities()));
      SecurityContextHolder.setContext(context);
      new HttpSessionSecurityContextRepository().saveContext(context, req, res);
      session.setAttribute(BrowserLabel.ATTRIBUTE, BrowserLabel.of(AuthHandlers.ua(req)));
      flow.resumedAs(session, user.getUserId());
      AuthenticationEvidence.resume(
          session,
          new AuthenticationEvidence(
              op.getAuthenticatedAt(),
              Arrays.asList(op.getAuthenticationMethods().split(" ")),
              op.getSecurityEpoch(),
              op.getFactorProof(),
              flow.getClientId()));
      opSessions.adopt(session, op, user.getUserId());
      return ResponseEntity.ok(Map.of("continue", req.getContextPath() + flow.continuation()));
    }
  }

  /** Removes a card from this browser (the account's sessions stay as they are). */
  @PostMapping("/login/accounts/forget")
  public ResponseEntity<Void> forget(@Valid @RequestBody Choice body, HttpServletRequest req) {
    return accounts.forget(req, body.account())
        ? ResponseEntity.noContent().build()
        : ResponseEntity.notFound().build();
  }
}
