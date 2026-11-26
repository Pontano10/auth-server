package es.construk.authserver.controller;

import es.construk.authserver.service.AppBlockService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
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
  private final es.construk.authserver.web.MachineWriteLimiter limiter;

  @PostMapping("/block")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.block')")
  public ResponseEntity<Void> block(
      @PathVariable String appCode, @PathVariable String userId, Authentication auth) {
    return run(auth, appCode, () -> blocks.block(appCode, userId));
  }

  @PostMapping("/unblock")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.block')")
  public ResponseEntity<Void> unblock(
      @PathVariable String appCode, @PathVariable String userId, Authentication auth) {
    return run(auth, appCode, () -> blocks.unblock(appCode, userId));
  }

  @PostMapping("/sessions/revoke")
  @PreAuthorize("@machineAccess.can(authentication, #appCode, 'users.sessions.revoke')")
  public ResponseEntity<Void> revokeSessions(
      @PathVariable String appCode, @PathVariable String userId, Authentication auth) {
    return run(auth, appCode, () -> blocks.revokeSessions(appCode, userId));
  }

  private ResponseEntity<Void> run(Authentication auth, String appCode, Runnable operation) {
    return limiter.run(
        auth,
        appCode,
        () -> {
          operation.run();
          return ResponseEntity.noContent().build();
        });
  }
}
