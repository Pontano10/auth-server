package es.construk.authserver.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.web.server.ResponseStatusException;

/** Residencia AR-6: la API de máquina publica códigos estables y nunca textos libres. */
class MachineApiErrorHandlerTest {
  private final MachineApiErrorHandler handler = new MachineApiErrorHandler();

  @Test
  void aCodeReasonIsPublishedAsIs() {
    var response = handler.status(new ResponseStatusException(HttpStatus.CONFLICT, "email_in_use"));
    assertEquals(409, response.getStatusCode().value());
    assertEquals("email_in_use", response.getBody().get("error"));
    assertEquals("no-store", response.getHeaders().getCacheControl());
  }

  @Test
  void freeTextOrMissingReasonsBecomeTheStatusName() {
    assertEquals(
        "forbidden",
        MachineApiErrorHandler.code(
            new ResponseStatusException(HttpStatus.FORBIDDEN, "No autorizado")));
    assertEquals(
        "not_found", MachineApiErrorHandler.code(new ResponseStatusException(HttpStatus.NOT_FOUND)));
    assertEquals(
        "error",
        MachineApiErrorHandler.code(new ResponseStatusException(HttpStatusCode.valueOf(599))));
  }
}
