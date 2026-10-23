package es.construk.authserver.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Interactive login failures retain only a validated transaction, never a form client identifier.
 */
public final class LoginResponses {
  private LoginResponses() {}

  public static void failure(
      HttpServletRequest request, HttpServletResponse response, PreAuthContext flow, String reason)
      throws IOException {
    String target = flow == null ? "/login.html?error=" : flow.page("login.html") + "&error=";
    response.sendRedirect(request.getContextPath() + target + reason);
  }

  public static void unavailable(HttpServletResponse response) throws IOException {
    response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
    response.setHeader("Retry-After", "30");
    response.setContentType("text/plain;charset=UTF-8");
    response
        .getWriter()
        .write(
            "El servicio de autenticación no está disponible temporalmente. Vuelve a intentarlo.");
  }
}
