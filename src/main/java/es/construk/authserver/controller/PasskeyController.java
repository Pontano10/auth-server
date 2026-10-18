package es.construk.authserver.controller;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.exception.PasswordExpiredException;
import es.construk.authserver.jpa.entity.FactorProof;
import es.construk.authserver.security.*;
import es.construk.authserver.service.*;
import es.construk.authserver.web.*;
import jakarta.servlet.http.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.Instant;
import java.util.Map;
import java.util.function.Function;
import lombok.RequiredArgsConstructor;
import org.springframework.http.*;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequiredArgsConstructor
public class PasskeyController {
  private final PasskeyService passkeys;
  private final OpSessionManager sessions;
  private final AccountSecurityService accounts;

  public record RegistrationOptions(@NotBlank @Size(max = 64) String label, boolean enforce) {}

  public record Verification(
      @Pattern(regexp = "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}") @NotNull String ceremonyId,
      @NotBlank @Size(max = 65536) String credential) {}

  public record Recovery(@NotBlank @Size(max = 100) String code) {}

  @GetMapping("/passkeys")
  public String page() {
    return "forward:/passkeys.html";
  }

  @GetMapping("/passkeys/list")
  @ResponseBody
  public Object list(HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          return passkeys.list(context(req, browser, false));
        });
  }

  @PostMapping("/passkeys/register/options")
  @ResponseBody
  public Object registerOptions(
      @Valid @RequestBody RegistrationOptions body, HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          return passkeys.beginRegistration(
              context(req, browser, false), body.label(), body.enforce());
        });
  }

  @PostMapping("/passkeys/register/verify")
  @ResponseBody
  public ResponseEntity<?> register(@Valid @RequestBody Verification body, HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          boolean ok =
              passkeys.finishRegistration(
                  context(req, browser, false), body.ceremonyId(), body.credential());
          if (!ok) return ResponseEntity.badRequest().body(Map.of("error", "passkey_rejected"));
          clear(browser);
          return ResponseEntity.ok(Map.of("reauthenticationRequired", true));
        });
  }

  @PostMapping("/passkeys/{id}/remove")
  @ResponseBody
  public Object remove(@PathVariable String id, HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          passkeys.remove(context(req, browser, false), id);
          clear(browser);
          return Map.of("reauthenticationRequired", true);
        });
  }

  @PostMapping("/mfa/passkey/options")
  @ResponseBody
  public Object authenticationOptions(HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          return passkeys.beginAuthentication(context(req, browser, true));
        });
  }

  @PostMapping("/mfa/passkey/verify")
  @ResponseBody
  public ResponseEntity<?> authenticate(
      @Valid @RequestBody Verification body, HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          var ctx = context(req, browser, true);
          FactorProof proof =
              passkeys.finishAuthentication(ctx, body.ceremonyId(), body.credential());
          if (proof == null) {
            accounts.onMfaFailure(
                ctx.userId(), ctx.clientId(), AuthHandlers.ip(req), AuthHandlers.ua(req));
            return ResponseEntity.badRequest().body(Map.of("error", "passkey_rejected"));
          }
          accounts.onMfaSuccess(
              ctx.userId(), ctx.clientId(), AuthHandlers.ip(req), AuthHandlers.ua(req));
          AuthenticationEvidence.secondFactor(browser, FactorProviderRegistry.WEBAUTHN_AMR, proof);
          var flow = PreAuthContext.authenticated(req);
          if (flow == null) throw denied();
          flow.setMfaOk(true);
          return ResponseEntity.ok(Map.of("continue", req.getContextPath() + flow.continuation()));
        });
  }

  @PostMapping("/passkeys/authenticate/options")
  @ResponseBody
  public Object managementOptions(HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          return passkeys.beginAuthentication(context(req, browser, false));
        });
  }

  @PostMapping("/passkeys/authenticate/verify")
  @ResponseBody
  public ResponseEntity<?> managementVerify(
      @Valid @RequestBody Verification body, HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          var ctx = context(req, browser, false);
          var proof = passkeys.finishAuthentication(ctx, body.ceremonyId(), body.credential());
          if (proof == null)
            return ResponseEntity.badRequest().body(Map.of("error", "passkey_rejected"));
          AuthenticationEvidence.secondFactor(browser, FactorProviderRegistry.WEBAUTHN_AMR, proof);
          return ResponseEntity.ok(Map.of("verified", true));
        });
  }

  @PostMapping("/mfa/passkey/recovery")
  @ResponseBody
  public ResponseEntity<?> recover(@Valid @RequestBody Recovery body, HttpServletRequest req) {
    return withBrowser(
        req,
        browser -> {
          var ctx = context(req, browser, true);
          if (!passkeys.beginRecovery(ctx, body.code())) {
            accounts.onMfaFailure(
                ctx.userId(), ctx.clientId(), AuthHandlers.ip(req), AuthHandlers.ua(req));
            return ResponseEntity.badRequest().body(Map.of("error", "recovery_rejected"));
          }
          var flow = PreAuthContext.authenticated(req);
          if (flow == null) throw denied();
          flow.setPasskeyRecoveryAt(Instant.now());
          flow.setPasskeyRecoveryEpoch(ctx.evidence().securityEpoch());
          return ResponseEntity.ok(
              Map.of(
                  "continue",
                  req.getContextPath()
                      + "/passkey-recovery.html?transaction_id="
                      + flow.getTransactionId()));
        });
  }

  private PasskeyService.Context context(
      HttpServletRequest req, HttpSession browser, boolean login) {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    if (auth == null
        || !auth.isAuthenticated()
        || !(auth.getPrincipal() instanceof SecurityUser user)) throw denied();
    var evidence = AuthenticationEvidence.get(browser);
    if (evidence == null
        || evidence.primaryClientId() == null
        || !accounts.isPwdAllowed(user.getUserId(), evidence.primaryClientId())
        || !accounts.isMfaAllowed(user.getUserId(), evidence.primaryClientId())) throw denied();
    try {
      accounts.enforcePasswordAgeOrThrow(user.getUserId(), evidence.primaryClientId());
    } catch (PasswordExpiredException ex) {
      throw denied();
    }
    String op = sessions.current(browser, user.getUserId(), evidence);
    if (op == null) throw denied();
    boolean limited = !login && req.getParameter("transaction_id") != null;
    var flow = login || limited ? PreAuthContext.authenticated(req) : null;
    if ((login || limited)
        && (flow == null || !accounts.isMfaAllowed(user.getUserId(), flow.getClientId())))
      throw denied();
    if (limited
        && (flow.getPasskeyRecoveryAt() == null
            || !RecentIdentityAuthentication.recent(flow.getPasskeyRecoveryAt(), Instant.now())
            || flow.getPasskeyRecoveryEpoch() != evidence.securityEpoch())) throw denied();
    return new PasskeyService.Context(
        user.getUserId(),
        op,
        browser.getId(),
        flow == null ? "management" : flow.getTransactionId(),
        flow == null ? null : flow.getClientId(),
        evidence,
        limited);
  }

  private static <T> T withBrowser(HttpServletRequest req, Function<HttpSession, T> operation) {
    var browser = req.getSession(false);
    if (browser == null) throw denied();
    synchronized (browser) {
      try {
        browser.getCreationTime();
      } catch (IllegalStateException ex) {
        throw denied();
      }
      return operation.apply(browser);
    }
  }

  private static void clear(HttpSession browser) {
    AuthenticationEvidence.clear(browser);
    PreAuthContext.clear(browser);
    browser.removeAttribute("SPRING_SECURITY_CONTEXT");
    SecurityContextHolder.clearContext();
  }

  private static ResponseStatusException denied() {
    return new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Reautenticación requerida");
  }
}
