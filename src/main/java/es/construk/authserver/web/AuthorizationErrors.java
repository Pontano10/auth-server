package es.construk.authserver.web;

import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.service.AuthorizationService;
import es.construk.authserver.util.OAuthUris;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;

/** Authorization errors use a callback only after its client and URI are unambiguously trusted. */
@Component
@RequiredArgsConstructor
public class AuthorizationErrors {
  private final AuthorizationService authorizationService;

  public ResponseEntity<?> response(HttpServletRequest request, String error) {
    if (!(request.getContextPath() + "/authorize").equals(request.getRequestURI()))
      return json(error);
    String[] modes = request.getParameterValues("response_mode");
    if (modes != null && (modes.length != 1 || (!modes[0].isEmpty() && !"query".equals(modes[0]))))
      return ResponseEntity.badRequest().build();
    String client = single(request, "client_id"), redirect = single(request, "redirect_uri");
    try {
      authorizationService.validateRedirect(client, redirect);
    } catch (OAuthJsonException invalidRedirect) {
      return json(error);
    }
    String state = single(request, "state");
    return ResponseEntity.status(302)
        .location(OAuthUris.response(redirect, "error", error, state))
        .build();
  }

  private static String single(HttpServletRequest request, String name) {
    String[] values = request.getParameterValues(name);
    return values != null && values.length == 1 ? values[0] : null;
  }

  private static ResponseEntity<Map<String, Object>> json(String error) {
    if ("temporarily_unavailable".equals(error))
      return ResponseEntity.status(503).header("Retry-After", "1").body(Map.of("error", error));
    return ResponseEntity.badRequest().body(Map.of("error", error));
  }
}
