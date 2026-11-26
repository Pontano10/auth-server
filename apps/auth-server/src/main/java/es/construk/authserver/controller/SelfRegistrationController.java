package es.construk.authserver.controller;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.web.AuthHandlers;
import es.construk.authserver.service.SelfRegistrationService;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.BrowserLabel;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

/**
 * Public side of the open registration (P2.13). The request is bound to the app of the caller's own
 * login transaction; when the capability is off for that app everything answers 404.
 *
 * <p>P2.19 (DA-13): the browser that asked for the link remembers, in its own session, which login
 * transaction each request belongs to. If that same browser confirms the link while the transaction
 * is still alive, the new account is signed in there (password evidence, new session id) and the
 * original {@code /authorize} resumes, so MFA, consent and every other gate still apply. Any other
 * browser, or an expired transaction, gets the previous answer: go back and sign in.
 */
@Slf4j
@RestController
@RequiredArgsConstructor
public class SelfRegistrationController {
  private final SelfRegistrationService registration;
  private final ClientRepository clients;
  private final UserDetailsService userDetails;
  private final es.construk.authserver.security.AccountSecurityService accSec;
  private final org.springframework.core.env.Environment environment;

  /** Session attribute: request id → login transaction id, for requests made from this browser. */
  static final String PENDING = "selfreg.pending";

  private static final int MAX_PENDING = 5;

  /** Whether and how the login page may offer «Create account» for the running transaction. */
  @GetMapping("/register/options")
  @Transactional(readOnly = true)
  public ResponseEntity<Map<String, Object>> options(HttpServletRequest request) {
    var app = appOf(request);
    var config = app == null ? null : registration.options(app.getId()).orElse(null);
    if (config == null) return json(HttpStatus.NOT_FOUND, Map.of());
    var body = new LinkedHashMap<String, Object>();
    body.put("termsVersion", config.getTermsVersion());
    body.put("termsUrl", config.getTermsUrl());
    return json(HttpStatus.OK, body);
  }

  /** Same 202 whether or not the address has an account; only limits and local validation differ. */
  @PostMapping(path = "/register/request", consumes = "application/x-www-form-urlencoded")
  @Transactional
  public ResponseEntity<Map<String, Object>> request(
      @RequestParam String email,
      @RequestParam(required = false) String terms,
      @RequestParam(required = false) String website,
      HttpServletRequest req) {
    var app = req.getQueryString() != null ? null : appOf(req);
    if (app == null) return json(HttpStatus.NOT_FOUND, Map.of());
    // Honeypot: a field no person sees. Bots get the same answer and nothing is sent.
    if (website != null && !website.isBlank()) return json(HttpStatus.ACCEPTED, Map.of("outcome", "requested"));
    var result = registration.request(app.getCode(), email, terms, req.getRemoteAddr());
    return switch (result.status()) {
      case ACCEPTED -> {
        remember(req, result.requestId());
        yield json(HttpStatus.ACCEPTED, Map.of("outcome", "requested"));
      }
      case DISABLED -> json(HttpStatus.NOT_FOUND, Map.of());
      case EMAIL -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "email"));
      case TERMS -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "terms"));
      case LIMITED -> limited(result.retryAfterSeconds());
    };
  }

  /** Consumes the link (never the GET of the page): wrong, used and expired links look the same. */
  @PostMapping(path = "/register/confirm", consumes = "application/x-www-form-urlencoded")
  public ResponseEntity<Map<String, Object>> confirm(
      @RequestParam String credential,
      @RequestParam String username,
      @RequestParam String newPwd,
      @RequestParam String confirmPwd,
      HttpServletRequest req,
      HttpServletResponse res) {
    if (req.getQueryString() != null) return json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "credential"));
    var budget = registration.confirmBudget(req.getRemoteAddr());
    if (!budget.allowed()) return limited(budget.retryAfterSeconds());
    SelfRegistrationService.Confirmed result;
    try {
      result = registration.register(credential, username, newPwd, confirmPwd);
    } catch (DataIntegrityViolationException raced) {
      // Another confirmation took the same username (or e-mail) first; the link was not spent.
      // The e-mail case reads as a spent link: the address already has an account.
      return json(
          HttpStatus.UNPROCESSABLE_ENTITY,
          Map.of("outcome", emailTaken(raced) ? "credential" : "username"));
    }
    return switch (result.outcome()) {
      case CREATED -> created(result, req, res);
      case USERNAME -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "username"));
      case PASSWORD -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "password"));
      case INVALID, LIMITED -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "credential"));
    };
  }

  /** Binds an accepted request to this browser's login transaction (bounded, newest wins). */
  private static void remember(HttpServletRequest req, String requestId) {
    var flow = PreAuthContext.get(req);
    var session = req.getSession(false);
    if (flow == null || session == null || requestId == null) return;
    synchronized (session) {
      var pending = new LinkedHashMap<String, String>(pendingOf(session));
      pending.put(requestId, flow.getTransactionId());
      while (pending.size() > MAX_PENDING) pending.remove(pending.keySet().iterator().next());
      session.setAttribute(PENDING, pending);
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<String, String> pendingOf(HttpSession session) {
    var value = session.getAttribute(PENDING);
    return value instanceof Map<?, ?> map ? (Map<String, String>) map : Map.of();
  }

  static boolean emailTaken(DataIntegrityViolationException e) {
    String text = String.valueOf(e.getMostSpecificCause().getMessage()).toLowerCase(java.util.Locale.ROOT);
    return text.contains("email");
  }

  /**
   * The account already exists when this runs: if signing it in fails (database trouble), the
   * answer is the plain «created» without continuation, never an error for a successful sign-up.
   */
  private ResponseEntity<Map<String, Object>> created(
      SelfRegistrationService.Confirmed result, HttpServletRequest req, HttpServletResponse res) {
    try {
      return signIn(result, req, res);
    } catch (RuntimeException e) {
      log.warn("Sign-in after sign-up skipped ({})", e.getClass().getSimpleName());
      SecurityContextHolder.clearContext();
      return json(HttpStatus.OK, Map.of("outcome", "created"));
    }
  }

  /** Signs the new account in only in the browser that asked for the link, then resumes its login. */
  private ResponseEntity<Map<String, Object>> signIn(
      SelfRegistrationService.Confirmed result, HttpServletRequest req, HttpServletResponse res) {
    var session = req.getSession(false);
    if (session == null) return json(HttpStatus.OK, Map.of("outcome", "created"));
    synchronized (session) {
      var pending = new LinkedHashMap<String, String>(pendingOf(session));
      String transactionId = pending.remove(result.requestId());
      if (transactionId == null) return json(HttpStatus.OK, Map.of("outcome", "created"));
      session.setAttribute(PENDING, pending);
      var flow = PreAuthContext.get(session, transactionId);
      var client = flow == null ? null : clients.findById(flow.getClientId()).orElse(null);
      if (client == null || !Objects.equals(client.getApp().getId(), result.appId()))
        return json(HttpStatus.OK, Map.of("outcome", "created"));
      var user = (SecurityUser) userDetails.loadUserByUsername(usernameOf(result));
      // Same bookkeeping as a password sign-in (AuthHandlers): access record and user event.
      accSec.onPwdSuccess(user.getUserId(), flow.getClientId(), AuthHandlers.ip(req), AuthHandlers.ua(req));
      req.changeSessionId();
      // A new CSRF token after authenticating, as Spring's form login does.
      var csrf = es.construk.authserver.config.SecurityConfig.webCsrfRepository(environment);
      csrf.saveToken(csrf.generateToken(req), req, res);
      var context = SecurityContextHolder.createEmptyContext();
      context.setAuthentication(
          UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities()));
      SecurityContextHolder.setContext(context);
      new HttpSessionSecurityContextRepository().saveContext(context, req, res);
      session.setAttribute(BrowserLabel.ATTRIBUTE, BrowserLabel.of(AuthHandlers.ua(req)));
      flow.authenticatedAs(session, user.getUserId());
      AuthenticationEvidence.password(session, user.getSecurityEpoch(), flow.getClientId());
      registration.signedIn(result);
      return json(
          HttpStatus.OK,
          Map.of("outcome", "created", "continue", req.getContextPath() + flow.continuation()));
    }
  }

  private String usernameOf(SelfRegistrationService.Confirmed result) {
    return registration.usernameOf(result.userId());
  }

  private es.construk.authserver.jpa.entity.App appOf(HttpServletRequest request) {
    var flow = PreAuthContext.get(request);
    if (flow == null) return null;
    return clients.findById(flow.getClientId()).map(c -> c.getApp()).orElse(null);
  }

  private static ResponseEntity<Map<String, Object>> limited(long retryAfter) {
    return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
        .header("Retry-After", Long.toString(Math.max(1, retryAfter)))
        .cacheControl(CacheControl.noStore())
        .contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("error", "temporarily_unavailable"));
  }

  private static ResponseEntity<Map<String, Object>> json(HttpStatus status, Map<String, Object> body) {
    return ResponseEntity.status(status)
        .cacheControl(CacheControl.noStore())
        .contentType(MediaType.APPLICATION_JSON)
        .body(body);
  }
}
