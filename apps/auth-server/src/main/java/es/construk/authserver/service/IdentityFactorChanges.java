package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Creation may provision factors; editing an existing identity must use its recovery contract. */
public final class IdentityFactorChanges {
  private IdentityFactorChanges() {}

  public static void requireUnchanged(User user, Boolean required, String method) {
    String requested =
        method == null ? user.getMfaMethod() : method.isBlank() ? null : method.trim();
    if ((required != null && required != user.isRequireMfa())
        || !Objects.equals(requested, user.getMfaMethod())
        || (Boolean.FALSE.equals(required) && user.getMfaMethod() != null))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT,
          "Modificar factores existentes requiere su flujo de identidad protegido");
  }
}
