package es.construk.authserver.controller;

import es.construk.authserver.service.AppBlockService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/**
 * Administración de personas por clientes de máquina (P2.15): token {@code client_credentials}
 * con la audiencia de máquina y un scope por operación; solo personas vinculadas a la aplicación
 * del propio cliente.
 */
@RestController
@RequestMapping("/provision/apps/{appCode}/users/{userId}")
@RequiredArgsConstructor
public class MachineUserController {
  private final AppBlockService blocks;

  @PostMapping("/block")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.block')")
  public void block(@PathVariable String appCode, @PathVariable String userId) {
    blocks.block(appCode, userId);
  }

  @PostMapping("/unblock")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.block')")
  public void unblock(@PathVariable String appCode, @PathVariable String userId) {
    blocks.unblock(appCode, userId);
  }

  @PostMapping("/sessions/revoke")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.sessions.revoke')")
  public void revokeSessions(@PathVariable String appCode, @PathVariable String userId) {
    blocks.revokeSessions(appCode, userId);
  }
}
