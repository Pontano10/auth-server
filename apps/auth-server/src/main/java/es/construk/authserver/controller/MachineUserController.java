package es.construk.authserver.controller;

import es.construk.authserver.service.AppBlockService;
import es.construk.authserver.web.RateLimitStore;
import es.construk.authserver.web.SharedStateKeyHasher;
import java.time.Duration;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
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
  /** P2.18 (DA-10): writes per machine client, app and minute; a backoffice never needs more. */
  static final int WRITES_PER_MINUTE = 60;

  private final AppBlockService blocks;
  private final RateLimitStore limits;
  private final SharedStateKeyHasher hasher;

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

  /** Charged after authorization, so nobody else can spend a client's budget: 429 when spent. */
  private ResponseEntity<Void> run(Authentication auth, String appCode, Runnable operation) {
    var decision =
        limits.check(
            hasher.rateLimitKey("machine-admin:" + auth.getName() + ":" + appCode),
            WRITES_PER_MINUTE,
            Duration.ofMinutes(1));
    if (!decision.allowed()) {
      es.construk.authserver.ops.AuthMetrics.rateLimited("/provision/apps/users");
      return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
          .header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1, decision.retryAfterSeconds())))
          .build();
    }
    operation.run();
    return ResponseEntity.noContent().build();
  }
}
