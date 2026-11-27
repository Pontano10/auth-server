package es.construk.authserver.controller;

import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

/**
 * Errores de la API de máquina ({@code /provision/**}) con un código estable en el cuerpo:
 * {@code {"error":"email_in_use"}}. Sin esto, Spring responde con su cuerpo genérico y oculta el
 * motivo, y el integrador tiene que adivinar qué conflicto hubo (Residencia AR-6). Solo se publica
 * el motivo si ya es un código ({@code minúsculas_y_guiones_bajos}); un texto libre se sustituye por
 * el nombre del estado HTTP para no filtrar detalles internos.
 */
@RestControllerAdvice(
    assignableTypes = {
      MachineAdminController.class,
      MachineUserController.class,
      ProvisioningController.class
    })
@Order(Ordered.HIGHEST_PRECEDENCE)
public class MachineApiErrorHandler {
  private static final Pattern CODE = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");

  @ExceptionHandler(ResponseStatusException.class)
  public ResponseEntity<Map<String, Object>> status(ResponseStatusException error) {
    return ResponseEntity.status(error.getStatusCode())
        .headers(error.getHeaders())
        .header(HttpHeaders.CACHE_CONTROL, "no-store")
        .body(Map.of("error", code(error)));
  }

  static String code(ResponseStatusException error) {
    String reason = error.getReason();
    if (reason != null && CODE.matcher(reason).matches()) return reason;
    var known = org.springframework.http.HttpStatus.resolve(error.getStatusCode().value());
    return known == null ? "error" : known.name().toLowerCase(java.util.Locale.ROOT);
  }
}
