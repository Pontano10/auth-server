package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.web.BrowserLabel;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * The data-subject rights of the GDPR: a copy of what the server holds about a person (access and
 * portability) and the removal of their personal data (erasure).
 *
 * <p>Erasure anonymizes the account instead of deleting its row: audit records and expired tokens
 * keep pointing at an opaque id, which no longer leads to a person. What the server keeps for its
 * own legal claims (sign-in events with their IP) is removed by the retention job, and the export
 * says so.
 */
@Service
@RequiredArgsConstructor
public class AccountDataService {
  private static final int LOGIN_DAYS = 180;
  private static final int AUDIT_ROWS = 100;
  /** The portal's API proxy carries at most 64 KiB, so the copy lists the most recent rows. */
  private static final int LOGIN_ROWS = 200;

  private final UserRepository users;
  private final PersonalDataService personalData;
  private final AdminUserQueryService userQueries;
  private final AuthorizationRevocationService revocations;
  private final AuditLogService audit;
  private final JdbcTemplate jdbc;
  private final PasswordEncoder encoder;
  private final AppUserLinks appLinks;
  private final UserLifecycleEvents events;
  private final ErasureTrailService trail;
  private final AppManagementAccessService currentUsers;

  @Transactional(readOnly = true)
  public Map<String, Object> export(String userId) {
    var user = users.findById(userId).orElseThrow(AccountDataService::notFound);
    var out = new LinkedHashMap<String, Object>();
    out.put("formato", 1);
    out.put("generado", Instant.now());
    var account = new LinkedHashMap<String, Object>();
    account.put("userId", user.getUserId());
    account.put("usuario", user.getUsername());
    account.put("correo", user.getEmail());
    account.put("correoVerificado", user.isEmailVerified());
    account.put("activo", user.isEnabled());
    account.put("segundoFactor", user.isRequireMfa() ? user.getMfaMethod() : null);
    account.put("creada", user.getCreatedAt());
    out.put("cuenta", account);
    out.put("datosPersonales", personalData.get(userId));
    out.put(
        "atributos",
        jdbc.queryForList(
            "SELECT a.code AS app, d.attr_key AS atributo, ua.attr_value AS valor"
                + " FROM oidc_user_attribute ua JOIN oidc_attribute_def d ON d.id = ua.def_id"
                + " JOIN oidc_app a ON a.id = d.app_id WHERE ua.user_id = ? ORDER BY a.code, d.attr_key",
            userId));
    out.put("roles", userQueries.rolesByUser(userId));
    out.put(
        "grupos",
        jdbc.queryForList(
            "SELECT g.slug AS grupo, g.name AS nombre, (SELECT COUNT(*) FROM oidc_group_admin ga"
                + " WHERE ga.group_id = g.id AND ga.user_id = ?) > 0 AS administrador"
                + " FROM oidc_group g JOIN oidc_group_member gm ON gm.group_id = g.id"
                + " WHERE gm.user_id = ? ORDER BY g.slug",
            userId,
            userId));
    out.put(
        "permisosDados",
        jdbc.queryForList(
            "SELECT client_id AS aplicacion, scopes AS permisos, created_at AS desde"
                + " FROM oidc_consent WHERE user_id = ? ORDER BY created_at",
            userId));
    out.put(
        "passkeys",
        jdbc.queryForObject(
            "SELECT COUNT(*) FROM oidc_passkey WHERE user_id = ? AND revoked_at IS NULL",
            Long.class,
            userId));
    out.put(
        "cuentasVinculadas",
        jdbc.queryForList(
            "SELECT idp_slug AS proveedor, linked_at AS desde, last_login_at AS ultimoAcceso"
                + " FROM oidc_external_identity WHERE user_id = ? ORDER BY linked_at",
            userId));
    var logins =
        jdbc.queryForList(
            "SELECT created_at AS cuando, kind AS paso, success AS correcto, reason AS motivo,"
                + " client_id AS aplicacion, ip_address AS ip, user_agent AS navegador"
                + " FROM oidc_auth_login_event WHERE user_id = ? AND created_at >= ?"
                + " ORDER BY created_at DESC LIMIT " + LOGIN_ROWS,
            userId,
            java.sql.Timestamp.from(Instant.now().minus(LOGIN_DAYS, ChronoUnit.DAYS)));
    logins.forEach(row -> row.put("navegador", BrowserLabel.of((String) row.get("navegador"))));
    out.put("accesos", logins);
    out.put("accesosRecortados", logins.size() >= LOGIN_ROWS);
    out.put(
        "registroSobreTi",
        jdbc.queryForList(
            "SELECT created_at AS cuando, action AS accion FROM audit_log"
                + " WHERE target_type = 'USER' AND target_id = ? ORDER BY created_at DESC LIMIT "
                + AUDIT_ROWS,
            userId));
    return out;
  }

  /** Lo que respondió «Eliminar»: borrada, o petición anotada en esas aplicaciones (AR-8). */
  public record Outcome(boolean erased, List<String> requestedApps) {}

  /**
   * «Eliminar mi cuenta» o el borrado por la superadministración. Si es la propia persona y alguna
   * aplicación vinculada trata el borrado como petición (AR-8, apagado por defecto), no se borra:
   * se anota la petición en esas aplicaciones y se les avisa. En el resto de casos, se borra.
   */
  @Transactional
  public Outcome eraseOrRequest(String userId) {
    if (!users.existsById(userId)) throw notFound();
    if (self(userId)) {
      var requestApps = trail.requestApps(appLinks.appsOf(userId).values());
      if (!requestApps.isEmpty()) return new Outcome(false, trail.requestErasure(userId, requestApps));
    }
    erase(userId);
    return new Outcome(true, List.of());
  }

  /** Anonymizes the account. Refused while the person still holds an administration role. */
  @Transactional
  public void erase(String userId) {
    if (!users.existsById(userId)) throw notFound();
    // Los vínculos desaparecen al borrar los roles: se anotan antes para avisar a sus aplicaciones.
    var linkedApps = appLinks.appsOf(userId).values();
    boolean self = self(userId);
    Long admin =
        jdbc.queryForObject(
            "SELECT COUNT(*) FROM oidc_user_role ur JOIN oidc_role r ON r.id = ur.role_id"
                + " JOIN oidc_app a ON a.id = r.app_id WHERE ur.user_id = ? AND a.code = 'GLOBAL'"
                + " AND r.name IN ('admin', 'superadmin')",
            Long.class,
            userId);
    if (admin != null && admin > 0)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "admin_role_must_be_removed_first");

    // AR-8: antes de borrar nada, apartar la identificación y los accesos si alguien debe
    // conservarlos (política de una aplicación vinculada, copia global o retención por incidente).
    trail.capture(
        userId, linkedApps, self ? ErasureTrailService.SELF : ErasureTrailService.ADMIN);
    revocations.revokeAllSessions(userId);
    for (String table :
        List.of(
            "oidc_browser_account",
            "oidc_user_photo",
            "oidc_user_attribute",
            "oidc_user_profile",
            "oidc_user_totp",
            "oidc_external_identity",
            "oidc_passkey_challenge",
            "oidc_passkey",
            "oidc_factor_recovery_code",
            "oidc_factor_recovery_approval",
            "oidc_coordinate_card",
            "oidc_coordinate_card_meta",
            "oidc_consent",
            "oidc_password_history",
            "oidc_pairwise_subject",
            "oidc_user_app_state",
            "oidc_user_app_block",
            "oidc_registration_request",
            "oidc_app_admin_user",
            "oidc_group_member",
            "oidc_group_admin",
            "oidc_user_role"))
      jdbc.update("DELETE FROM " + table + " WHERE user_id = ?", userId);

    var user = users.findByUserIdForUpdate(userId).orElseThrow(AccountDataService::notFound);
    user.setUsername("eliminado-" + userId.substring(0, Math.min(8, userId.length())));
    user.setEmail(null);
    user.setPasswordHash(encoder.encode(UUID.randomUUID() + UUID.randomUUID().toString()));
    user.setEnabled(false);
    user.setRequireMfa(false);
    user.setMfaMethod(null);
    user.setPasskeyHandle(null);
    users.save(user);
    audit.record("ERASE_ACCOUNT", "USER", userId, null, self ? "origin=self" : "origin=admin");
    trail.completeRequests(userId);
    events.publishDeleted(
        userId,
        linkedApps,
        self ? UserLifecycleEvents.ORIGIN_SELF : UserLifecycleEvents.ORIGIN_ADMIN);
  }

  /** Whether the signed-in person is the account owner (not a superadmin acting on it). */
  private boolean self(String userId) {
    var auth = org.springframework.security.core.context.SecurityContextHolder.getContext()
        .getAuthentication();
    return auth != null && userId.equals(currentUsers.currentUserId(auth));
  }

  private static ResponseStatusException notFound() {
    return new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado");
  }
}
