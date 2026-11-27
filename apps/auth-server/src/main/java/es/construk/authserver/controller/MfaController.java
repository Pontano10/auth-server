package es.construk.authserver.controller;

import static es.construk.authserver.web.AuthHandlers.ip;
import static es.construk.authserver.web.AuthHandlers.ua;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.jpa.entity.AuthEventKind;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.security.SecurityPolicyService;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.authserver.service.MfaPolicyService;
import es.construk.authserver.service.MfaService;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

@Controller
@RequiredArgsConstructor
public class MfaController {
  private final MfaService mfa;
  private final es.construk.authserver.service.PasskeyService passkeys;
  private final es.construk.authserver.service.FactorRecoveryService recovery;
  private final AccountSecurityService accountSecurity;
  private final SecurityPolicyService securityPolicy;
  private final MfaPolicyService mfaPolicy;
  private final AuthLoginEventService authLoginEventService;

  /** Punto de entrada: crea reto y sirve mfa.html (estático) */
  @GetMapping("/mfa")
  public String mfaPage(HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return "redirect:/login.html";
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return "redirect:/login.html?error=session";

      // Bloqueo por MFA
      if (!accountSecurity.isMfaAllowed(ctx.getUserId(), ctx.getClientId())) {
        var pol = securityPolicy.forClient(ctx.getClientId());
        // Mostrar mensaje bloqueado (p.ej. redirige con query param)
        return "redirect:"
            + ctx.page("mfa.html")
            + "&locked="
            + URLEncoder.encode(
                pol.contactEmail() == null ? "" : pol.contactEmail(), StandardCharsets.UTF_8)
            + (accountSecurity.globallyLocked(ctx.getUserId(), true) ? "&scope=all" : "");
      }

      if (!mfaPolicy.isMfaRequired(ctx.getUserId(), ctx.getClientId(), ctx.isRiskStepUp())) {
        ctx.setMfaOk(true);
        return "redirect:" + backToAuthorize(ctx);
      }

      MfaMethod method;
      try {
        method = mfaPolicy.methodFor(ctx.getUserId(), ctx.getClientId(), ctx.isRiskStepUp(), strongRequested(ctx));
      } catch (MfaPolicyService.StrongFactorRequiredException noStrongFactor) {
        // ASVS 6.3.6: the mailed code is not allowed here and there is nothing stronger yet.
        return "redirect:" + ctx.page("mfa.html") + "&nofactor=1";
      }
      if (method == MfaMethod.NONE) {
        ctx.setMfaOk(true);
        return "redirect:" + backToAuthorize(ctx);
      }

      if (method == MfaMethod.WEBAUTHN) return "forward:/passkey-login.html";
      String emailReal = mfaPolicy.getEmail(ctx.getUserId());
      if (mfa.currentChallenge(ctx.factorSession(session)) == null)
        mfa.startChallenge(ctx.factorSession(session), method, emailReal, ctx.getUserId());

      return "forward:/mfa.html"; // archivo estático en /static
    }
  }

  /** Devuelve info del reto actual (para la UI estática) */
  @GetMapping("/mfa/status")
  @ResponseBody
  public ResponseEntity<MfaService.MfaChallenge> status(HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return ResponseEntity.status(401).build();
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return ResponseEntity.status(401).build();

      var ch = mfa.currentChallenge(ctx.factorSession(session));
      return ch == null ? ResponseEntity.noContent().build() : ResponseEntity.ok(ch);
    }
  }

  /** Reenvía/regenere el reto actual */
  @PostMapping("/mfa/resend")
  @ResponseBody
  public ResponseEntity<MfaService.MfaChallenge> resend(HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return ResponseEntity.status(401).build();
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return ResponseEntity.status(401).build();

      if (!accountSecurity.isMfaAllowed(ctx.getUserId(), ctx.getClientId()))
        return ResponseEntity.status(429).build();
      MfaMethod method = mfaPolicy.methodFor(ctx.getUserId(), ctx.getClientId(), ctx.isRiskStepUp(), strongRequested(ctx));
      if (method == MfaMethod.WEBAUTHN) return ResponseEntity.status(409).build();
      String emailReal = mfaPolicy.getEmail(ctx.getUserId());
      var ch = mfa.startChallenge(ctx.factorSession(session), method, emailReal, ctx.getUserId());
      authLoginEventService.logEvent(
          ctx.getUserId(),
          ctx.getClientId(),
          AuthEventKind.RESEND.name(),
          true,
          null,
          ip(req),
          ua(req));
      return ResponseEntity.ok(ch);
    }
  }

  /** Verifica el código */
  @PostMapping("/mfa/verify")
  public String verify(@RequestParam("code") String code, HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return "redirect:/login.html?error=session";
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return "redirect:/login.html?error=session";
      if (!accountSecurity.isMfaAllowed(ctx.getUserId(), ctx.getClientId())) {
        return "redirect:" + ctx.page("mfa");
      }
      if (mfaPolicy.methodFor(ctx.getUserId(), ctx.getClientId(), ctx.isRiskStepUp(), strongRequested(ctx)) == MfaMethod.WEBAUTHN)
        return "redirect:" + ctx.page("mfa");
      if (!mfa.verify(ctx.factorSession(session), code, ctx.getUserId())) {
        accountSecurity.onMfaFailure(ctx.getUserId(), ctx.getClientId(), ip(req), ua(req));
        return "redirect:" + ctx.page("mfa") + "&error=invalid_code";
      }
      accountSecurity.onMfaSuccess(ctx.getUserId(), ctx.getClientId(), ip(req), ua(req));
      String method =
          switch (mfaPolicy.methodFor(ctx.getUserId(), ctx.getClientId(), ctx.isRiskStepUp(), strongRequested(ctx))) {
            case EMAIL_CODE -> es.construk.authserver.security.FactorProviderRegistry.EMAIL_AMR;
            case TOTP -> es.construk.authserver.security.FactorProviderRegistry.TOTP_AMR;
            default -> es.construk.authserver.security.FactorProviderRegistry.CARD_AMR;
          };
      es.construk.authserver.web.AuthenticationEvidence.secondFactor(
          session,
          method,
          passkeys.legacyProof(ctx.getUserId(), ctx.getClientId(), method, ctx.getTransactionId()));
      ctx.setMfaOk(true);
      return "redirect:" + backToAuthorize(ctx);
    }
  }

  @PostMapping(path = "/mfa/recovery/verify", consumes = "application/x-www-form-urlencoded")
  public String recovery(@RequestParam String code, HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return "redirect:/login.html?error=session";
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return "redirect:/login.html?error=session";
      if (mfaPolicy.methodFor(ctx.getUserId(), ctx.getClientId(), ctx.isRiskStepUp(), strongRequested(ctx)) == MfaMethod.WEBAUTHN)
        return "redirect:" + ctx.page("mfa");
      if (req.getQueryString() != null
          || !accountSecurity.isMfaAllowed(ctx.getUserId(), ctx.getClientId()))
        return "redirect:" + ctx.page("mfa") + "&error=invalid_recovery_code";
      if (!recovery.consume(ctx.getUserId(), code)) {
        accountSecurity.onMfaFailure(ctx.getUserId(), ctx.getClientId(), ip(req), ua(req));
        return "redirect:" + ctx.page("mfa") + "&error=invalid_recovery_code";
      }
      mfa.clear(ctx.factorSession(session));
      accountSecurity.onMfaSuccess(ctx.getUserId(), ctx.getClientId(), ip(req), ua(req));
      es.construk.authserver.web.AuthenticationEvidence.secondFactor(
          session,
          es.construk.authserver.security.FactorProviderRegistry.RECOVERY_AMR,
          passkeys.legacyProof(
              ctx.getUserId(),
              ctx.getClientId(),
              es.construk.authserver.security.FactorProviderRegistry.RECOVERY_AMR,
              ctx.getTransactionId()));
      ctx.setMfaOk(true);
      return "redirect:" + backToAuthorize(ctx);
    }
  }

  @PostMapping("/mfa/cancel")
  public String cancel(HttpServletRequest req) {
    var session = req.getSession(false);
    if (session != null) {
      synchronized (session) {
        var ctx = PreAuthContext.authenticated(req);
        if (ctx != null) {
          PreAuthContext.complete(session, ctx);
          throw new OAuthRedirectException(
              "access_denied", ctx.getReq().getRedirectUri(), ctx.getReq().getState());
        }
      }
    }
    return "redirect:/login.html?error=session";
  }

  private String backToAuthorize(PreAuthContext ctx) {
    return ctx.continuation();
  }

  /** P2.18: `acr_values` asks for {@link es.construk.authserver.service.AcrLevels#MFA}. */
  private static boolean strongRequested(PreAuthContext ctx) {
    return es.construk.authserver.service.AcrLevels.requested(ctx.getReq().getAcrValues()) == 3;
  }
}
