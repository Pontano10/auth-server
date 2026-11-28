package es.construk.authserver.controller;

import es.construk.authserver.service.AccountActionService;
import java.net.URI;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * P2.27: enlace estable para que una aplicación envíe a la persona a cambiar su contraseña, MFA,
 * passkeys, correo… en Auth Server y vuelva después a la aplicación. Público: si no hay sesión, el
 * portal pide iniciarla y luego abre la sección pedida.
 */
@RestController
@RequiredArgsConstructor
public class AccountActionController {
  private final AccountActionService actions;

  @GetMapping("/account/actions/{action}")
  public ResponseEntity<Void> start(
      @PathVariable String action,
      @RequestParam("client_id") String clientId,
      @RequestParam("return_to") String returnTo) {
    if (!AccountActionService.ACTIONS.containsKey(action))
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown_action");
    String target =
        actions
            .portalUrl(action, clientId, returnTo)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_return_to"));
    return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(target)).build();
  }
}
