package es.construk.authserver.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** A stable product error, separate from an authorization failure or an OAuth grant. */
public class IdentityReauthenticationRequiredException extends ResponseStatusException {
  private static final long serialVersionUID = 1L;

  public IdentityReauthenticationRequiredException() {
    super(HttpStatus.FORBIDDEN, "Vuelva a autenticarse para realizar esta operación de identidad");
  }
}
