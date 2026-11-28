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
        method = next(ctx, session);
      } catch (MfaPolicyService.StrongFactorRequiredException noStrongFactor) {
        // None of the methods this sign-in accepts is set up on the account yet.
        return "redirect:" + ctx.page("mfa.html") + "&nofactor=1";
      }
      if (method == MfaMethod.NONE) {
        ctx.setMfaOk(true);
        return "redirect:" + backToAuthorize(ctx);
      }

      if (method == MfaMethod.WEBAUTHN) return "forward:/passkey-login.html";
      String emailReal = mfaPolicy.getEmail(ctx.getUserId());
      var current = mfa.currentChallenge(ctx.factorSession(session));
      if (current != null && current.getMethod() != method) {
        mfa.clear(ctx.factorSession(session));
        current = null;
      }
      if (current == null)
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
      MfaMethod method = next(ctx, session);
      if (method == MfaMethod.WEBAUTHN || method == MfaMethod.NONE)
        return ResponseEntity.status(409).build();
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
      // The challenge on screen decides which factor this code proves (the person may have
      // switched method); a challenge the policy no longer accepts is started again.
      var challenge = mfa.currentChallenge(ctx.factorSession(session));
      MfaMethod expected;
      try {
        expected = next(ctx, session);
      } catch (MfaPolicyService.StrongFactorRequiredException e) {
        return "redirect:" + ctx.page("mfa");
      }
      if (challenge == null || challenge.getMethod() != expected)
        return "redirect:" + ctx.page("mfa");
      if (!mfa.verify(ctx.factorSession(session), code, ctx.getUserId())) {
        accountSecurity.onMfaFailure(ctx.getUserId(), ctx.getClientId(), ip(req), ua(req));
        return "redirect:" + ctx.page("mfa") + "&error=invalid_code";
      }
      accountSecurity.onMfaSuccess(ctx.getUserId(), ctx.getClientId(), ip(req), ua(req));
      ctx.chooseMfa(null);
      String method =
          switch (challenge.getMethod()) {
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
      // A recovery code is a level-2 stand-in; a passkey has its own recovery page.
      MfaMethod expected;
      try {
        expected = next(ctx, session);
      } catch (MfaPolicyService.StrongFactorRequiredException e) {
        expected = MfaMethod.NONE;
      }
      if (expected == MfaMethod.WEBAUTHN
          || !MfaPolicyService.recoveryAccepted(mfaPolicy.plan(ctx.getUserId(), ctx.getClientId())))
        return "redirect:" + ctx.page("mfa") + "&error=invalid_recovery_code";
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

  /** One method the person may switch to on the verification page. */
  public record Option(String id, String method, int level, boolean current) {}

  /** What the page shows: the step of a cumulative sign-in and the methods to switch to. */
  public record Options(int step, int total, String current, java.util.List<Option> methods) {}

  @GetMapping("/mfa/options")
  @ResponseBody
  public ResponseEntity<Options> options(HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return ResponseEntity.status(401).build();
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return ResponseEntity.status(401).build();
      var plan = mfaPolicy.plan(ctx.getUserId(), ctx.getClientId());
      var done = done(ctx, session);
      MfaMethod current;
      try {
        current = next(ctx, session);
      } catch (MfaPolicyService.StrongFactorRequiredException e) {
        current = MfaMethod.NONE;
      }
      var pending = mfaPolicy.pending(plan, done, emailPrimary(session));
      var seen = new java.util.HashSet<MfaMethod>();
      var list = new java.util.ArrayList<Option>();
      for (var f : pending) {
        // Both kinds of passkey are one challenge on the page.
        if (!seen.add(f.method())) continue;
        list.add(new Option(f.method().name(), f.method().name(), f.level(), f.method() == current));
      }
      int proven =
          (int)
              done.stream()
                  .filter(amr -> !amr.equals(es.construk.authserver.security.FactorProviderRegistry.RECOVERY_AMR))
                  .distinct()
                  .count();
      int total = Math.max(1, plan.required() ? plan.factors() : 1);
      return ResponseEntity.ok(
          new Options(Math.min(total, proven + 1), total, current.name(), java.util.List.copyOf(list)));
    }
  }

  /** The person picks another accepted method for this factor; the current challenge is dropped. */
  @PostMapping(path = "/mfa/choose", consumes = "application/x-www-form-urlencoded")
  public String choose(@RequestParam("method") String method, HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return "redirect:/login.html?error=session";
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return "redirect:/login.html?error=session";
      var plan = mfaPolicy.plan(ctx.getUserId(), ctx.getClientId());
      var wanted =
          mfaPolicy.pending(plan, done(ctx, session), emailPrimary(session)).stream()
              .filter(f -> f.method().name().equalsIgnoreCase(method))
              .findFirst();
      if (wanted.isPresent()) {
        ctx.chooseMfa(wanted.get().name());
        mfa.clear(ctx.factorSession(session));
      }
      return "redirect:" + ctx.page("mfa");
    }
  }

  /** The challenge for the next factor: the person's pick, else the best accepted method. */
  private MfaMethod next(PreAuthContext ctx, jakarta.servlet.http.HttpSession session) {
    return mfaPolicy.methodFor(
        ctx.getUserId(),
        ctx.getClientId(),
        ctx.isRiskStepUp(),
        strongRequested(ctx),
        ctx.getMfaChoice(),
        done(ctx, session),
        emailPrimary(session));
  }

  private static boolean emailPrimary(jakarta.servlet.http.HttpSession session) {
    var evidence = es.construk.authserver.web.AuthenticationEvidence.get(session);
    return evidence != null && evidence.emailCodeSignIn();
  }

  /** Second factors already proven in this sign-in (cumulative MFA never asks one twice). */
  private java.util.List<String> done(PreAuthContext ctx, jakarta.servlet.http.HttpSession session) {
    var evidence = es.construk.authserver.web.AuthenticationEvidence.get(session);
    return passkeys.completedFactors(
        ctx.getUserId(), ctx.getClientId(), evidence, ctx.getTransactionId());
  }

  private String backToAuthorize(PreAuthContext ctx) {
    return ctx.continuation();
  }

  /** P2.18: `acr_values` asks for {@link es.construk.authserver.service.AcrLevels#MFA}. */
  private static boolean strongRequested(PreAuthContext ctx) {
    return es.construk.authserver.service.AcrLevels.requested(ctx.getReq().getAcrValues()) == 3;
  }
}
