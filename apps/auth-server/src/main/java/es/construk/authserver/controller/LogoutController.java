package es.construk.authserver.controller;

import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.util.OAuthUris;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.HtmlUtils;

@Controller
@RequiredArgsConstructor
public class LogoutController {

  /**
   * Session attribute with the client whose app brands the sign-out pages. Only set when an
   * id_token_hint proved the client, so nobody can show another app's brand by naming its client.
   */
  public static final String BRAND_CLIENT = "logout.brand.client";

  private final ClientRepository clientRepository;
  private final es.construk.authserver.service.AuthorizationRevocationService revocations;
  private final es.construk.authserver.service.PairwiseSubjectService pairwiseSubjects;

  @org.springframework.beans.factory.annotation.Autowired
  private es.construk.authserver.service.JwtService jwtService;

  public ResponseEntity<String> confirmation(
      String clientId, String redirectUri, String state, HttpServletRequest request) {
    return confirmation(clientId, redirectUri, state, null, request);
  }

  public ResponseEntity<Void> logout(
      String clientId,
      String redirectUri,
      String state,
      HttpServletRequest request,
      HttpServletResponse response) {
    return logout(clientId, redirectUri, state, null, request, response);
  }

  @GetMapping("/logout")
  public ResponseEntity<String> confirmation(
      @RequestParam(value = "client_id", required = false) String clientId,
      @RequestParam(value = "post_logout_redirect_uri", required = false) String redirectUri,
      @RequestParam(required = false) String state,
      @RequestParam(value = "id_token_hint", required = false) String hint,
      HttpServletRequest request) {
    clientId = resolveClient(clientId, hint);
    if ((redirectUri != null && !isAllowed(clientId, redirectUri))
        || (state != null && state.length() > 128)) return ResponseEntity.badRequest().build();
    brandFor(request, hint == null || hint.isBlank() ? null : clientId);
    var csrf = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
    String html =
        "<!doctype html><html lang=\"es\"><head><meta charset=\"UTF-8\"><meta name=\"viewport\""
            + " content=\"width=device-width, initial-scale=1.0\"><meta name=\"color-scheme\""
            + " content=\"light dark\"><title>Cerrar sesión</title><link rel=\"icon\""
            + " href=\"construk.svg\"><link rel=\"stylesheet\" href=\"assets/auth.css\"><script"
            + " src=\"assets/brand-wait.js\"></script>"
            + "</head><body data-branding=\"logout\"><main class=\"card\"><header"
            + " class=\"header\"><div class=\"brand\""
            + " aria-hidden=\"true\"><img src=\"construk.svg\" alt=\"construk.es\"><div"
            + " class=\"brand-name\">construk.es</div></div><h1>Cerrar sesión</h1><p"
            + " class=\"sub\">Se cerrará la sesión en este servidor de autenticación y en las"
            + " aplicaciones conectadas.</p></header><form method=\"post\" action=\""
            + escape(request.getContextPath() + "/logout")
            + "\" class=\"section\">"
            + hidden("client_id", clientId)
            + hidden("id_token_hint", hint)
            + hidden("post_logout_redirect_uri", redirectUri)
            + hidden("state", state == null ? "" : state)
            + hidden(csrf.getParameterName(), csrf.getToken())
            + "<div class=\"actions\"><button class=\"btn\" type=\"submit\">Cerrar"
            + " sesión</button></div></form><div class=\"footer\"><span>&copy; construk.es</span></div>"
            + "</main><script src=\"assets/i18n.js\" defer></script>"
            + "<script src=\"assets/branding.js\" defer></script></body></html>";
    return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(html);
  }

  @PostMapping("/logout")
  public ResponseEntity<Void> logout(
      @RequestParam(value = "client_id", required = false) String clientId,
      @RequestParam(value = "post_logout_redirect_uri", required = false) String redirectUri,
      @RequestParam(required = false) String state,
      @RequestParam(value = "id_token_hint", required = false) String hint,
      HttpServletRequest request,
      HttpServletResponse response) {
    clientId = resolveClient(clientId, hint);
    if ((redirectUri != null && !isAllowed(clientId, redirectUri))
        || (state != null && state.length() > 128)) {
      return ResponseEntity.badRequest().build();
    }
    String brandClient = hint == null || hint.isBlank() ? null : clientId;
    var browser = request.getSession(false);
    if (browser != null) {
      synchronized (browser) {
        boolean valid = true;
        try {
          browser.getCreationTime();
        } catch (IllegalStateException ex) {
          valid = false;
        }
        if (valid) {
          revocations.logout(browser);
          new SecurityContextLogoutHandler().logout(request, response, null);
        }
      }
    } else new SecurityContextLogoutHandler().logout(request, response, null);
    if (redirectUri == null) {
      // The "signed out" page keeps the app's brand: a fresh, short session that holds only that.
      if (brandClient != null) {
        var fresh = request.getSession(true);
        fresh.setMaxInactiveInterval(300);
        fresh.setAttribute(BRAND_CLIENT, brandClient);
      }
      return ResponseEntity.status(303)
          .location(URI.create(request.getContextPath() + "/logged-out.html"))
          .build();
    }
    URI target =
        state == null || state.isEmpty()
            ? URI.create(redirectUri)
            : OAuthUris.response(redirectUri, "state", state, null);
    return ResponseEntity.status(302).location(target).build();
  }

  private String resolveClient(String clientId, String hint) {
    if (hint == null || hint.isBlank()) return clientId;
    var authentication =
        org.springframework.security.core.context.SecurityContextHolder.getContext()
            .getAuthentication();
    String subject =
        authentication != null
                && authentication.getPrincipal()
                    instanceof es.construk.authserver.config.SecurityUser user
            ? user.getUserId()
            : null;
    var claims =
        jwtService.validateLogoutHint(
            hint,
            subject,
            tokenClaims -> {
              if (tokenClaims.getAudience() == null || tokenClaims.getAudience().size() != 1)
                return null;
              String audience = tokenClaims.getAudience().getFirst();
              if ((clientId != null && !clientId.equals(audience))
                  || !clientRepository.existsById(audience)) return null;
              return pairwiseSubjects.internalUserId(audience, tokenClaims.getSubject());
            });
    String hintedClient = claims.getAudience().getFirst();
    if ((clientId != null && !clientId.equals(hintedClient))
        || !clientRepository.existsById(hintedClient))
      throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
    return hintedClient;
  }

  /** Remembers (or forgets) the client that brands the sign-out pages of this browser. */
  private static void brandFor(HttpServletRequest request, String clientId) {
    if (clientId != null) request.getSession(true).setAttribute(BRAND_CLIENT, clientId);
    else {
      var session = request.getSession(false);
      if (session != null) session.removeAttribute(BRAND_CLIENT);
    }
  }

  private boolean isAllowed(String clientId, String uri) {
    return OAuthUris.isSafeRedirect(uri)
        && clientRepository.findPostLogoutRedirectUris(clientId).stream().anyMatch(uri::equals);
  }

  private static String escape(String value) {
    return HtmlUtils.htmlEscape(value == null ? "" : value);
  }

  private static String hidden(String name, String value) {
    if (value == null) return "";
    return "<input type=\"hidden\" name=\"" + escape(name) + "\" value=\"" + escape(value) + "\">";
  }
}
