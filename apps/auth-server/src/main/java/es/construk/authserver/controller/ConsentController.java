package es.construk.authserver.controller;

import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.service.ConsentService;
import es.construk.authserver.util.OAuthScopes;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequiredArgsConstructor
public class ConsentController {

  private final ConsentService consentService;

  @GetMapping("/consent")
  public String consentPage(HttpServletRequest req, Map<String, Object> model) {
    var ctx = PreAuthContext.authenticated(req);
    if (ctx == null) return "redirect:/login.html";

    model.putAll(details(ctx));
    return "forward:/consent.html"; // consent.html
  }

  @GetMapping("/consent/status")
  @ResponseBody
  public Map<String, Object> consentStatus(HttpServletRequest req) {
    var ctx = PreAuthContext.authenticated(req);
    if (ctx == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);

    return details(ctx);
  }

  @PostMapping("/consent/decide")
  public String decide(@RequestParam("decision") String decision, HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return "redirect:/login.html?error=session";
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return "redirect:/login.html?error=session";
      var r = ctx.getReq();

      if ("deny".equals(decision)) {
        // OIDC: access_denied
        PreAuthContext.complete(req.getSession(false), ctx);
        throw new OAuthRedirectException("access_denied", r.getRedirectUri(), r.getState());
      }

      if (!"accept".equals(decision))
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Decisión no válida");
      // accept
      try {
        ctx.approveConsent(
            consentService.accept(
                ctx.getUserId(), r.getClientId(), r.getScope(), r.getClaims(), session));
      } catch (es.construk.authserver.exception.OAuthJsonException ex) {
        throw new OAuthRedirectException(ex.getCode(), r.getRedirectUri(), r.getState());
      }
      return "redirect:" + backToAuthorize(ctx);
    }
  }

  private Map<String, Object> details(PreAuthContext ctx) {
    var r = ctx.getReq();
    var requested =
        OAuthScopes.parse(r.getScope()).stream().filter(s -> !s.equals("openid")).toList();
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("clientId", r.getClientId());
    out.put("redirectUri", r.getRedirectUri());
    out.put("scopes", requested);
    out.put("claimsByScope", claimsByScope(requested));
    var claims = es.construk.authserver.util.OidcClaimsRequest.parse(r.getClaims());
    var requestedClaims = new ArrayList<Map<String, Object>>();
    claims.idToken().stream()
        .sorted()
        .forEach(
            claim ->
                requestedClaims.add(
                    Map.of(
                        "destination",
                        "id_token",
                        "claim",
                        claim,
                        "essential",
                        claims.essentialIdToken().contains(claim))));
    claims.userInfo().stream()
        .sorted()
        .forEach(
            claim ->
                requestedClaims.add(
                    Map.of(
                        "destination",
                        "userinfo",
                        "claim",
                        claim,
                        "essential",
                        claims.essentialUserInfo().contains(claim))));
    out.put("requestedClaims", requestedClaims);
    return out;
  }

  /* Utilidades */

  private Map<String, List<String>> claimsByScope(List<String> scopes) {
    var map = new HashMap<String, List<String>>();
    for (String s : scopes) {
      switch (s) {
        case "profile" -> map.put("profile", List.of("name", "preferred_username", "locale", "zoneinfo"));
        case "phone" -> map.put("phone", List.of("phone_number"));
        case "email" -> map.put("email", List.of("email", "email_verified"));
        case "offline_access" -> map.put("offline_access", List.of("(emitir refresh_token)"));
        case "attributes" ->
            map.put("attributes", List.of("(atributos que la aplicación tiene guardados sobre ti)"));
        default -> map.put(s, List.of("(definición personalizada)"));
      }
    }
    return map;
  }

  private String backToAuthorize(PreAuthContext ctx) {
    return ctx.continuation();
  }
}
