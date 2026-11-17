package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserAppBlock;
import es.construk.authserver.jpa.entity.UserAppKey;
import es.construk.authserver.jpa.repository.*;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Bloqueo y revocación de sesiones de una persona dentro de UNA aplicación (P2.15).
 *
 * <p>Bloquear en la aplicación no desactiva la cuenta global ni toca otras aplicaciones: revoca los
 * tokens, códigos y sesiones ligadas a los clientes de esa aplicación y deniega emitir otros
 * nuevos hasta desbloquear. Solo actúa sobre personas vinculadas a la aplicación.
 */
@Service
@RequiredArgsConstructor
public class AppBlockService {
  private final UserRepository users;
  private final AppRepository apps;
  private final ClientRepository clients;
  private final UserAppBlockRepository blocks;
  private final AppUserLinks links;
  private final GrantLifecycleService grants;
  private final AuthCodeRepository codes;
  private final AuditLogService audit;
  private final UserLifecycleEvents events;

  @Transactional(readOnly = true)
  public boolean isBlocked(String userId, Long appId) {
    return appId != null && blocks.existsById(new UserAppKey(userId, appId));
  }

  /** Misma respuesta para «no existe» y «no vinculado»: no revela personas de otras aplicaciones. */
  private User linkedUser(String appCode, String userId) {
    var user = users.findByUserIdForUpdate(userId).orElse(null);
    if (user == null || !links.isLinked(userId, appCode))
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado en la aplicación");
    return user;
  }

  @Transactional
  public void block(String appCode, String userId) {
    var user = linkedUser(appCode, userId);
    var app = apps.findByCode(appCode).orElseThrow();
    var key = new UserAppKey(userId, app.getId());
    boolean already = blocks.existsById(key);
    if (!already) {
      var row = new UserAppBlock();
      row.setId(key);
      row.setBlockedBy(actor());
      blocks.save(row);
    }
    // Siempre se revoca (idempotente): cierra también lo emitido antes de un bloqueo fallido.
    revokeApp(appCode, user.getUserId(), "APP_BLOCKED");
    if (!already) {
      audit.record("APP_BLOCK_USER", "USER", userId, appCode, null);
      events.publish(
          userId, UserLifecycleEvents.BLOCKED, java.util.List.of(app), UserLifecycleEvents.SCOPE_APP);
    }
  }

  @Transactional
  public void unblock(String appCode, String userId) {
    linkedUser(appCode, userId);
    var app = apps.findByCode(appCode).orElseThrow();
    var key = new UserAppKey(userId, app.getId());
    if (blocks.existsById(key)) {
      blocks.deleteById(key);
      audit.record("APP_UNBLOCK_USER", "USER", userId, appCode, null);
      events.publish(
          userId, UserLifecycleEvents.UNBLOCKED, java.util.List.of(app), UserLifecycleEvents.SCOPE_APP);
    }
  }

  @Transactional
  public void revokeSessions(String appCode, String userId) {
    var user = linkedUser(appCode, userId);
    revokeApp(appCode, user.getUserId(), "APP_SESSIONS_REVOKED");
    audit.record("APP_REVOKE_USER_SESSIONS", "USER", userId, appCode, null);
  }

  private void revokeApp(String appCode, String userId, String reason) {
    for (var client : clients.findByApp_Code(appCode)) {
      grants.revokeExistingForUser(userId, client.getClientId(), reason);
      codes.invalidateForUserAndClient(userId, client.getClientId());
    }
  }

  private static String actor() {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    return auth == null || auth.getName() == null ? "SYSTEM" : auth.getName();
  }
}
