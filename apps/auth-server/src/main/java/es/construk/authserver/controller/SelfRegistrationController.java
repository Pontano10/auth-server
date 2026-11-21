package es.construk.authserver.controller;

import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.service.SelfRegistrationService;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

/**
 * Public side of the open registration (P2.13). The request is bound to the app of the caller's own
 * login transaction; when the capability is off for that app everything answers 404.
 */
@RestController
@RequiredArgsConstructor
public class SelfRegistrationController {
  private final SelfRegistrationService registration;
  private final ClientRepository clients;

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
      case ACCEPTED -> json(HttpStatus.ACCEPTED, Map.of("outcome", "requested"));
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
      HttpServletRequest req) {
    if (req.getQueryString() != null) return json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "credential"));
    var budget = registration.confirmBudget(req.getRemoteAddr());
    if (!budget.allowed()) return limited(budget.retryAfterSeconds());
    return switch (registration.confirm(credential, username, newPwd, confirmPwd)) {
      case CREATED -> json(HttpStatus.OK, Map.of("outcome", "created"));
      case USERNAME -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "username"));
      case PASSWORD -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "password"));
      case INVALID, LIMITED -> json(HttpStatus.UNPROCESSABLE_ENTITY, Map.of("outcome", "credential"));
    };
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
