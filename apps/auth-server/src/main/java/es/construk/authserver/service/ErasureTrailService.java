package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.AppErasurePolicy;
import es.construk.authserver.jpa.entity.ErasureRequest;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.ops.ErasureTrailProperties;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

/**
 * AR-8 (Residencia D-166): borrar una cuenta sin perder el rastro que permite defender a la
 * empresa (RGPD art. 17.3.e; interés legítimo, art. 6.1.f).
 *
 * <p>Al borrar, si una aplicación vinculada lo tiene activado (o hay copia global o retención por
 * incidente), se apartan la identificación mínima y los accesos de la persona. Cada aplicación ve
 * solo lo suyo: su fila del apartado y los accesos por sus clientes; la superadministración lo ve
 * todo con el código {@code GLOBAL}. Toda consulta, exportación y retención queda en la auditoría
 * (que es de solo añadir). Sin nada activado el borrado es el de siempre.
 */
@Service
@RequiredArgsConstructor
public class ErasureTrailService {
  public static final String GLOBAL = "GLOBAL";
  public static final String SELF = "SELF";
  public static final String ADMIN = "ADMIN";

  /** Filas por página de consulta y de exportación: el proxy del portal lleva como mucho 64 KiB. */
  public static final int DEFAULT_PAGE = 100;

  public static final int MAX_PAGE = 1000;
  private static final int MAX_LIST = 500;
  private static final int MAX_REASON = 500;

  private final JdbcTemplate jdbc;
  private final AuditLogService audit;
  private final AppRepository apps;
  private final AppUserLinks links;
  private final ErasureTrailProperties props;
  private final UserLifecycleEvents events;
  private final ObjectMapper json;

  // ---------------------------------------------------------------- política por aplicación

  /** Política efectiva de una aplicación (los valores por defecto si no tiene fila). */
  public record Policy(
      String app,
      boolean keepTrail,
      Integer trailDays,
      int effectiveDays,
      String selfEraseMode,
      boolean globalTrail,
      int globalDays) {}

  public record PolicyRequest(Boolean keepTrail, Integer trailDays, String selfEraseMode) {}

  @Transactional(readOnly = true)
  public Policy policy(String appCode) {
    App app = app(appCode);
    var row = policyRow(app.getId());
    boolean keep = row != null && Boolean.TRUE.equals(row.get("keep_trail"));
    Integer days = row == null ? null : toInteger(row.get("trail_days"));
    String mode = row == null ? AppErasurePolicy.ERASE : (String) row.get("self_erase_mode");
    return new Policy(
        app.getCode(),
        keep,
        days,
        days == null ? props.retentionDays() : days,
        mode,
        props.enabled(),
        props.retentionDays());
  }

  @Transactional
  public Policy setPolicy(String appCode, PolicyRequest request) {
    if (GLOBAL.equals(appCode))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "global_has_no_policy");
    App app = app(appCode);
    boolean keep = request != null && Boolean.TRUE.equals(request.keepTrail());
    Integer days = request == null ? null : request.trailDays();
    if (days != null && (days < 30 || days > 3650))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "trail_days_out_of_range");
    String mode =
        request == null || request.selfEraseMode() == null
            ? AppErasurePolicy.ERASE
            : request.selfEraseMode();
    if (!AppErasurePolicy.ERASE.equals(mode) && !AppErasurePolicy.REQUEST.equals(mode))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_self_erase_mode");
    Timestamp now = Timestamp.from(Instant.now());
    int updated =
        jdbc.update(
            "UPDATE oidc_app_erasure_policy SET keep_trail = ?, trail_days = ?, self_erase_mode = ?,"
                + " updated_at = ? WHERE app_id = ?",
            keep,
            days,
            mode,
            now,
            app.getId());
    if (updated == 0)
      jdbc.update(
          "INSERT INTO oidc_app_erasure_policy (app_id, keep_trail, trail_days, self_erase_mode,"
              + " updated_at) VALUES (?, ?, ?, ?, ?)",
          app.getId(),
          keep,
          days,
          mode,
          now);
    audit.record(
        "ERASURE_POLICY_SET",
        "APP",
        app.getCode(),
        app.getCode(),
        "keepTrail=" + keep + " trailDays=" + days + " selfEraseMode=" + mode);
    return policy(appCode);
  }

  // ---------------------------------------------------------------- captura al borrar

  /**
   * Aparta la identificación mínima y los accesos de la persona antes de anonimizarla. Va en la
   * transacción del borrado: o se aparta y se borra, o no pasa nada. Sin aplicaciones que lo
   * pidan, sin copia global y sin retención por incidente, no guarda nada.
   */
  @Transactional(propagation = Propagation.MANDATORY)
  public void capture(String userId, Collection<App> linkedApps, String origin) {
    Long already =
        jdbc.queryForObject(
            "SELECT COUNT(*) FROM oidc_erased_account WHERE user_id = ?", Long.class, userId);
    if (already != null && already > 0) return;
    Instant now = Instant.now();
    Map<String, Instant> keepByApp = new LinkedHashMap<>();
    for (App app : linkedApps) {
      var row = policyRow(app.getId());
      if (row != null && Boolean.TRUE.equals(row.get("keep_trail")))
        keepByApp.put(app.getCode(), now.plus(Duration.ofDays(days(row))));
    }
    boolean globalHold = false;
    for (String held :
        jdbc.queryForList(
            "SELECT app_code FROM oidc_trail_hold WHERE user_id = ? AND released_at IS NULL",
            String.class,
            userId)) {
      if (held == null) globalHold = true;
      else
        keepByApp.computeIfAbsent(
            held,
            code ->
                now.plus(
                    Duration.ofDays(
                        apps.findByCode(code)
                            .map(a -> days(policyRow(a.getId())))
                            .orElse(props.retentionDays()))));
    }
    Instant globalKeep = props.enabled() || globalHold ? now.plus(props.retention()) : null;
    if (keepByApp.isEmpty() && globalKeep == null) return;

    var identity =
        jdbc.queryForMap(
            "SELECT u.username AS username, u.email AS email, p.display_name AS display_name"
                + " FROM oidc_user u LEFT JOIN oidc_user_profile p ON p.user_id = u.user_id"
                + " WHERE u.user_id = ?",
            userId);
    String id = UUID.randomUUID().toString();
    jdbc.update(
        "INSERT INTO oidc_erased_account (id, user_id, username, display_name, last_email, origin,"
            + " erased_by, erased_at, keep_until) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        id,
        userId,
        identity.get("username"),
        identity.get("display_name"),
        identity.get("email"),
        SELF.equals(origin) ? SELF : ADMIN,
        actor(),
        Timestamp.from(now),
        globalKeep == null ? null : Timestamp.from(globalKeep));
    keepByApp.forEach(
        (code, until) ->
            jdbc.update(
                "INSERT INTO oidc_erased_account_app (erased_id, app_code, keep_until)"
                    + " VALUES (?, ?, ?)",
                id,
                code,
                Timestamp.from(until)));

    Set<String> kept = keepByApp.keySet();
    int copied = 0;
    for (var access : liveAccesses(userId, null, 0, props.maxRows() * 2)) {
      String code = (String) access.get("aplicacion");
      if (globalKeep == null && (code == null || !kept.contains(code))) continue;
      jdbc.update(
          "INSERT INTO oidc_erased_account_access (erased_id, \"at\", source, kind, success,"
              + " reason, client_id, app_code, ip_address, user_agent, sid)"
              + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          id,
          Timestamp.from(Instant.parse((String) access.get("cuando"))),
          access.get("origen"),
          access.get("paso"),
          access.get("correcto"),
          access.get("motivo"),
          access.get("cliente"),
          code,
          access.get("ip"),
          access.get("navegador"),
          access.get("sid"));
      copied++;
    }
    audit.record(
        "TRAIL_CAPTURE",
        "USER",
        userId,
        null,
        "apps=" + String.join(",", kept) + " global=" + (globalKeep != null) + " accesses=" + copied);
  }

  // ---------------------------------------------------------------- consulta

  /** Cuentas borradas que conserva la aplicación (o todas, con {@code GLOBAL}). Auditada. */
  @Transactional
  public List<Map<String, Object>> erasedAccounts(String appCode) {
    String code = scope(appCode);
    List<Map<String, Object>> out =
        code == null
            ? jdbc.query(
                "SELECT e.*, e.keep_until AS app_keep FROM oidc_erased_account e"
                    + " ORDER BY e.erased_at DESC LIMIT " + MAX_LIST,
                (rs, i) -> erasedRow(rs))
            : jdbc.query(
                "SELECT e.*, a.keep_until AS app_keep FROM oidc_erased_account e"
                    + " JOIN oidc_erased_account_app a ON a.erased_id = e.id AND a.app_code = ?"
                    + " ORDER BY e.erased_at DESC LIMIT " + MAX_LIST,
                (rs, i) -> erasedRow(rs),
                code);
    for (var row : out) row.put("retenida", held((String) row.get("userId"), code));
    audit.record("TRAIL_LIST", "APP", appCode, code, "rows=" + out.size());
    return out;
  }

  /**
   * Ficha de una persona: identificación apartada (si la cuenta está borrada y la aplicación la
   * conserva), una página de accesos y sus retenciones. Auditada.
   */
  @Transactional
  public Map<String, Object> detail(String appCode, String userId, int offset, int limit) {
    String code = scope(appCode);
    var out = trail(code, userId, offset, limit);
    audit.record(
        "TRAIL_VIEW", "USER", userId, code, "offset=" + offset + " rows=" + rows(out));
    return out;
  }

  /** Lo que se exporta: el contenido tal cual se firmó y su huella SHA-256. */
  public record Export(String algorithm, String sha256, String generated, String content) {}

  /**
   * Una parte de la exportación con fecha y huella: {@code content} es el texto JSON exacto y
   * {@code sha256} su resumen en UTF-8, también anotado en la auditoría (de solo añadir).
   */
  @Transactional
  public Export export(String appCode, String userId, int offset, int limit) {
    String code = scope(appCode);
    var trail = trail(code, userId, offset, limit);
    Instant now = Instant.now();
    var doc = new LinkedHashMap<String, Object>();
    doc.put("formato", 1);
    doc.put("generado", now.toString());
    doc.put("servidor", "auth-server");
    doc.put("aplicacion", code == null ? GLOBAL : code);
    doc.put("exportadoPor", actor());
    doc.putAll(trail);
    String content = json.writeValueAsString(doc);
    String sha = sha256(content);
    audit.record(
        "TRAIL_EXPORT",
        "USER",
        userId,
        code,
        "sha256=" + sha + " offset=" + offset + " rows=" + rows(trail));
    return new Export("SHA-256", sha, now.toString(), content);
  }

  private Map<String, Object> trail(String code, String userId, int offset, int limit) {
    int from = Math.max(0, offset);
    int size = limit <= 0 ? DEFAULT_PAGE : Math.min(limit, MAX_PAGE);
    var erased = erasedFor(code, userId);
    // Without a set-aside record, an app admin only sees the live accesses of a person under an
    // active incident hold of their app: the IP of the people of an app is otherwise for the
    // superadmin only (login history), as before AR-8.
    if (erased == null && (code == null ? !related(null, userId) : !held(userId, code)))
      throw notFound();
    var out = new LinkedHashMap<String, Object>();
    out.put("userId", userId);
    out.put("cuentaBorrada", erased);
    List<Map<String, Object>> accesses;
    long total;
    String erasedId = erased == null ? null : (String) erased.remove("id");
    if (erasedId != null && countVault(erasedId, code) > 0) {
      accesses = vaultAccesses(erasedId, code, from, size);
      total = countVault(erasedId, code);
    } else {
      accesses = liveAccesses(userId, code, from, size);
      total = countLive(userId, code);
    }
    out.put("accesosTotal", total);
    out.put("desde", from);
    out.put("accesos", accesses);
    out.put("retenciones", holdsOf(code, userId));
    return out;
  }

  private Map<String, Object> erasedFor(String code, String userId) {
    List<Map<String, Object>> rows =
        code == null
            ? jdbc.query(
                "SELECT e.*, e.keep_until AS app_keep FROM oidc_erased_account e WHERE e.user_id = ?",
                (rs, i) -> withId(rs),
                userId)
            : jdbc.query(
                "SELECT e.*, a.keep_until AS app_keep FROM oidc_erased_account e"
                    + " JOIN oidc_erased_account_app a ON a.erased_id = e.id AND a.app_code = ?"
                    + " WHERE e.user_id = ?",
                (rs, i) -> withId(rs),
                code,
                userId);
    return rows.isEmpty() ? null : rows.get(0);
  }

  private Map<String, Object> withId(ResultSet rs) throws SQLException {
    var row = erasedRow(rs);
    row.put("id", rs.getString("id"));
    return row;
  }

  private static Map<String, Object> erasedRow(ResultSet rs) throws SQLException {
    var row = new LinkedHashMap<String, Object>();
    row.put("userId", rs.getString("user_id"));
    row.put("usuario", rs.getString("username"));
    row.put("nombre", rs.getString("display_name"));
    row.put("ultimoCorreo", rs.getString("last_email"));
    row.put("origen", rs.getString("origin"));
    row.put("borradaPor", rs.getString("erased_by"));
    row.put("borrada", iso(rs.getTimestamp("erased_at")));
    row.put("conservarHasta", iso(rs.getTimestamp("app_keep")));
    return row;
  }

  private long countVault(String erasedId, String code) {
    Long n =
        code == null
            ? jdbc.queryForObject(
                "SELECT COUNT(*) FROM oidc_erased_account_access WHERE erased_id = ?",
                Long.class,
                erasedId)
            : jdbc.queryForObject(
                "SELECT COUNT(*) FROM oidc_erased_account_access WHERE erased_id = ?"
                    + " AND app_code = ?",
                Long.class,
                erasedId,
                code);
    return n == null ? 0 : n;
  }

  private List<Map<String, Object>> vaultAccesses(String erasedId, String code, int from, int size) {
    String sql =
        "SELECT \"at\" AS cuando, source AS origen, kind AS paso, success AS correcto,"
            + " reason AS motivo, client_id AS cliente, app_code AS aplicacion,"
            + " ip_address AS ip, user_agent AS navegador, sid AS sid"
            + " FROM oidc_erased_account_access WHERE erased_id = ?"
            + (code == null ? "" : " AND app_code = ?")
            + " ORDER BY \"at\" DESC, id DESC LIMIT ? OFFSET ?";
    return code == null
        ? jdbc.query(sql, (rs, i) -> accessRow(rs), erasedId, size, from)
        : jdbc.query(sql, (rs, i) -> accessRow(rs), erasedId, code, size, from);
  }

  /** Accesos que aún están en las tablas vivas (hasta que los borre la retención). */
  private List<Map<String, Object>> liveAccesses(String userId, String code, int from, int size) {
    String filter = code == null ? "" : " AND a.code = ?";
    String sql =
        "SELECT * FROM (SELECT s.\"at\" AS cuando, 'SIGN_IN' AS origen, CAST(NULL AS varchar(16))"
            + " AS paso, TRUE AS correcto, CAST(NULL AS varchar(64)) AS motivo,"
            + " s.client_id AS cliente, a.code AS aplicacion, s.ip_address AS ip,"
            + " s.user_agent AS navegador, s.sid AS sid FROM oidc_auth_success_login s"
            + " LEFT JOIN oidc_client c ON c.client_id = s.client_id"
            + " LEFT JOIN oidc_app a ON a.id = c.app_id WHERE s.user_id = ?"
            + filter
            + " UNION ALL SELECT e.created_at AS cuando, 'STEP' AS origen, e.kind AS paso,"
            + " e.success AS correcto, e.reason AS motivo, e.client_id AS cliente,"
            + " a.code AS aplicacion, e.ip_address AS ip, e.user_agent AS navegador,"
            + " CAST(NULL AS varchar(36)) AS sid FROM oidc_auth_login_event e"
            + " LEFT JOIN oidc_client c ON c.client_id = e.client_id"
            + " LEFT JOIN oidc_app a ON a.id = c.app_id WHERE e.user_id = ?"
            + filter
            + ") t ORDER BY cuando DESC LIMIT ? OFFSET ?";
    return code == null
        ? jdbc.query(sql, (rs, i) -> accessRow(rs), userId, userId, size, from)
        : jdbc.query(sql, (rs, i) -> accessRow(rs), userId, code, userId, code, size, from);
  }

  private long countLive(String userId, String code) {
    String join =
        " LEFT JOIN oidc_client c ON c.client_id = x.client_id LEFT JOIN oidc_app a ON a.id = c.app_id"
            + " WHERE x.user_id = ?"
            + (code == null ? "" : " AND a.code = ?");
    Object[] args = code == null ? new Object[] {userId} : new Object[] {userId, code};
    Long s =
        jdbc.queryForObject("SELECT COUNT(*) FROM oidc_auth_success_login x" + join, Long.class, args);
    Long e =
        jdbc.queryForObject("SELECT COUNT(*) FROM oidc_auth_login_event x" + join, Long.class, args);
    return (s == null ? 0 : s) + (e == null ? 0 : e);
  }

  private static Map<String, Object> accessRow(ResultSet rs) throws SQLException {
    var row = new LinkedHashMap<String, Object>();
    row.put("cuando", iso(rs.getTimestamp("cuando")));
    row.put("origen", rs.getString("origen"));
    row.put("paso", rs.getString("paso"));
    row.put("correcto", rs.getBoolean("correcto"));
    row.put("motivo", rs.getString("motivo"));
    row.put("cliente", rs.getString("cliente"));
    row.put("aplicacion", rs.getString("aplicacion"));
    row.put("ip", rs.getString("ip"));
    row.put("navegador", rs.getString("navegador"));
    row.put("sid", rs.getString("sid"));
    return row;
  }

  // ---------------------------------------------------------------- retención por incidente

  public record HoldRequest(String userId, String reason, Instant factsFrom, Instant factsUntil) {}

  @Transactional(readOnly = true)
  public List<Map<String, Object>> holds(String appCode) {
    String code = scope(appCode);
    String sql =
        "SELECT * FROM oidc_trail_hold"
            + (code == null ? "" : " WHERE app_code = ?")
            + " ORDER BY created_at DESC LIMIT "
            + MAX_LIST;
    return code == null
        ? jdbc.query(sql, (rs, i) -> holdRow(rs))
        : jdbc.query(sql, (rs, i) -> holdRow(rs), code);
  }

  private List<Map<String, Object>> holdsOf(String code, String userId) {
    String sql =
        "SELECT * FROM oidc_trail_hold WHERE user_id = ?"
            + (code == null ? "" : " AND app_code = ?")
            + " ORDER BY created_at DESC";
    return code == null
        ? jdbc.query(sql, (rs, i) -> holdRow(rs), userId)
        : jdbc.query(sql, (rs, i) -> holdRow(rs), userId, code);
  }

  /**
   * Conserva el rastro de una persona de la aplicación (o, con fechas, solo el de esos hechos)
   * hasta que se libere: la retención deja de borrar sus accesos y su registro de actividad, y si
   * se borra la cuenta se aparta aunque la aplicación no lo tenga activado.
   */
  @Transactional
  public Map<String, Object> hold(String appCode, HoldRequest request) {
    String code = scope(appCode);
    if (request == null || request.userId() == null || request.userId().isBlank())
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "user_required");
    String reason = reason(request.reason());
    if (request.factsFrom() != null
        && request.factsUntil() != null
        && request.factsFrom().isAfter(request.factsUntil()))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_facts_window");
    String userId = request.userId();
    if (erasedFor(code, userId) == null && !related(code, userId)) throw notFound();
    String id = UUID.randomUUID().toString();
    jdbc.update(
        "INSERT INTO oidc_trail_hold (id, user_id, app_code, reason, facts_from, facts_until,"
            + " created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        id,
        userId,
        code,
        reason,
        ts(request.factsFrom()),
        ts(request.factsUntil()),
        Timestamp.from(Instant.now()),
        actor());
    audit.record("TRAIL_HOLD", "USER", userId, code, "hold=" + id);
    return jdbc.query("SELECT * FROM oidc_trail_hold WHERE id = ?", (rs, i) -> holdRow(rs), id).get(0);
  }

  /** Libera una retención: desde ahí vuelven a correr los plazos normales. */
  @Transactional
  public Map<String, Object> release(String appCode, String holdId, String releaseReason) {
    String code = scope(appCode);
    String reason = reason(releaseReason);
    var rows =
        jdbc.queryForList(
            "SELECT user_id, app_code, released_at FROM oidc_trail_hold WHERE id = ?", holdId);
    if (rows.isEmpty()) throw notFound();
    var row = rows.get(0);
    if (code != null && !code.equals(row.get("app_code"))) throw notFound();
    if (row.get("released_at") != null)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "hold_already_released");
    jdbc.update(
        "UPDATE oidc_trail_hold SET released_at = ?, released_by = ?, release_reason = ?"
            + " WHERE id = ? AND released_at IS NULL",
        Timestamp.from(Instant.now()),
        actor(),
        reason,
        holdId);
    audit.record("TRAIL_RELEASE", "USER", (String) row.get("user_id"), code, "hold=" + holdId);
    return jdbc.query("SELECT * FROM oidc_trail_hold WHERE id = ?", (rs, i) -> holdRow(rs), holdId)
        .get(0);
  }

  private static Map<String, Object> holdRow(ResultSet rs) throws SQLException {
    var row = new LinkedHashMap<String, Object>();
    row.put("id", rs.getString("id"));
    row.put("userId", rs.getString("user_id"));
    row.put("aplicacion", rs.getString("app_code"));
    row.put("motivo", rs.getString("reason"));
    row.put("hechosDesde", iso(rs.getTimestamp("facts_from")));
    row.put("hechosHasta", iso(rs.getTimestamp("facts_until")));
    row.put("creada", iso(rs.getTimestamp("created_at")));
    row.put("creadaPor", rs.getString("created_by"));
    row.put("liberada", iso(rs.getTimestamp("released_at")));
    row.put("liberadaPor", rs.getString("released_by"));
    row.put("motivoLiberacion", rs.getString("release_reason"));
    return row;
  }

  // ---------------------------------------------------------------- «Eliminar mi cuenta»

  /** Aplicaciones vinculadas en las que «Eliminar mi cuenta» es una petición a su administración. */
  @Transactional(readOnly = true)
  public List<App> requestApps(Collection<App> linkedApps) {
    List<App> out = new ArrayList<>();
    for (App app : linkedApps) {
      var row = policyRow(app.getId());
      if (row != null && AppErasurePolicy.REQUEST.equals(row.get("self_erase_mode"))) out.add(app);
    }
    return out;
  }

  /** Qué pasará si la persona elimina su cuenta, para decírselo antes (D-166: se le informa). */
  @Transactional(readOnly = true)
  public Map<String, Object> preview(String userId) {
    var linked = links.appsOf(userId).values();
    var requests = requestApps(linked);
    int keepDays = props.enabled() ? props.retentionDays() : 0;
    List<String> keepApps = new ArrayList<>();
    for (App app : linked) {
      var row = policyRow(app.getId());
      if (row != null && Boolean.TRUE.equals(row.get("keep_trail"))) {
        keepApps.add(app.getName());
        keepDays = Math.max(keepDays, days(row));
      }
    }
    var out = new LinkedHashMap<String, Object>();
    out.put("modo", requests.isEmpty() ? AppErasurePolicy.ERASE : AppErasurePolicy.REQUEST);
    out.put("aplicacionesPeticion", requests.stream().map(App::getName).toList());
    out.put("conservaRastro", keepDays > 0);
    out.put("conservarDias", keepDays);
    out.put("aplicacionesRastro", keepApps);
    out.put("pendiente", pendingRequestApps(userId));
    return out;
  }

  /** Anota la petición en cada aplicación (sin duplicar las pendientes) y las avisa. */
  @Transactional
  public List<String> requestErasure(String userId, Collection<App> requestApps) {
    List<String> codes = new ArrayList<>();
    for (App app : requestApps) {
      Long pending =
          jdbc.queryForObject(
              "SELECT COUNT(*) FROM oidc_erasure_request WHERE user_id = ? AND app_code = ?"
                  + " AND status = 'PENDING'",
              Long.class,
              userId,
              app.getCode());
      codes.add(app.getCode());
      if (pending != null && pending > 0) continue;
      jdbc.update(
          "INSERT INTO oidc_erasure_request (id, user_id, app_code, status, created_at)"
              + " VALUES (?, ?, ?, 'PENDING', ?)",
          UUID.randomUUID().toString(),
          userId,
          app.getCode(),
          Timestamp.from(Instant.now()));
      audit.record("ERASURE_REQUESTED", "USER", userId, app.getCode(), null);
      events.publishErasureRequested(userId, app);
    }
    return codes;
  }

  @Transactional(readOnly = true)
  public List<Map<String, Object>> requests(String appCode) {
    String code = scope(appCode);
    String sql =
        "SELECT r.*, u.username AS username, u.email AS email FROM oidc_erasure_request r"
            + " LEFT JOIN oidc_user u ON u.user_id = r.user_id"
            + (code == null ? "" : " WHERE r.app_code = ?")
            + " ORDER BY r.created_at DESC LIMIT "
            + MAX_LIST;
    return code == null
        ? jdbc.query(sql, (rs, i) -> requestRow(rs))
        : jdbc.query(sql, (rs, i) -> requestRow(rs), code);
  }

  /** La administración da la petición por atendida (DONE) o la descarta (CANCELLED). */
  @Transactional
  public Map<String, Object> resolveRequest(
      String appCode, String requestId, String status, String note) {
    String code = scope(appCode);
    if (!ErasureRequest.DONE.equals(status) && !ErasureRequest.CANCELLED.equals(status))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_status");
    var rows =
        jdbc.queryForList(
            "SELECT user_id, app_code, status FROM oidc_erasure_request WHERE id = ?", requestId);
    if (rows.isEmpty()) throw notFound();
    var row = rows.get(0);
    if (code != null && !code.equals(row.get("app_code"))) throw notFound();
    if (!ErasureRequest.PENDING.equals(row.get("status")))
      throw new ResponseStatusException(HttpStatus.CONFLICT, "request_already_resolved");
    String clean = note == null || note.isBlank() ? null : reason(note);
    jdbc.update(
        "UPDATE oidc_erasure_request SET status = ?, resolved_at = ?, resolved_by = ?, note = ?"
            + " WHERE id = ? AND status = 'PENDING'",
        status,
        Timestamp.from(Instant.now()),
        actor(),
        clean,
        requestId);
    audit.record(
        "ERASURE_REQUEST_" + status,
        "USER",
        (String) row.get("user_id"),
        (String) row.get("app_code"),
        "request=" + requestId);
    return jdbc.query(
            "SELECT r.*, u.username AS username, u.email AS email FROM oidc_erasure_request r"
                + " LEFT JOIN oidc_user u ON u.user_id = r.user_id WHERE r.id = ?",
            (rs, i) -> requestRow(rs),
            requestId)
        .get(0);
  }

  /** Al borrar la cuenta, sus peticiones pendientes quedan atendidas. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void completeRequests(String userId) {
    jdbc.update(
        "UPDATE oidc_erasure_request SET status = 'DONE', resolved_at = ?, resolved_by = ?"
            + " WHERE user_id = ? AND status = 'PENDING'",
        Timestamp.from(Instant.now()),
        actor(),
        userId);
  }

  private List<String> pendingRequestApps(String userId) {
    return jdbc.queryForList(
        "SELECT app_code FROM oidc_erasure_request WHERE user_id = ? AND status = 'PENDING'"
            + " ORDER BY app_code",
        String.class,
        userId);
  }

  private static Map<String, Object> requestRow(ResultSet rs) throws SQLException {
    var row = new LinkedHashMap<String, Object>();
    row.put("id", rs.getString("id"));
    row.put("userId", rs.getString("user_id"));
    row.put("usuario", rs.getString("username"));
    row.put("correo", rs.getString("email"));
    row.put("aplicacion", rs.getString("app_code"));
    row.put("estado", rs.getString("status"));
    row.put("creada", iso(rs.getTimestamp("created_at")));
    row.put("resuelta", iso(rs.getTimestamp("resolved_at")));
    row.put("resueltaPor", rs.getString("resolved_by"));
    row.put("nota", rs.getString("note"));
    return row;
  }

  // ---------------------------------------------------------------- ayudas

  /** Null = todo (superadministración); si no, el código de la aplicación, que debe existir. */
  private String scope(String appCode) {
    if (GLOBAL.equals(appCode)) return null;
    return app(appCode).getCode();
  }

  private App app(String appCode) {
    if (appCode == null) throw notFound();
    return apps.findByCode(appCode).orElseThrow(ErasureTrailService::notFound);
  }

  /**
   * Relación de la persona con la aplicación: vinculada hoy, o con accesos por un cliente suyo
   * (así se puede retener el rastro de una cuenta ya borrada mientras dure la retención normal).
   */
  private boolean related(String code, String userId) {
    if (code == null) {
      Long n =
          jdbc.queryForObject("SELECT COUNT(*) FROM oidc_user WHERE user_id = ?", Long.class, userId);
      return n != null && n > 0;
    }
    if (links.appsOf(userId).values().stream().anyMatch(a -> code.equals(a.getCode()))) return true;
    return countLive(userId, code) > 0;
  }

  private boolean held(String userId, String code) {
    Long n =
        code == null
            ? jdbc.queryForObject(
                "SELECT COUNT(*) FROM oidc_trail_hold WHERE user_id = ? AND released_at IS NULL",
                Long.class,
                userId)
            : jdbc.queryForObject(
                "SELECT COUNT(*) FROM oidc_trail_hold WHERE user_id = ? AND released_at IS NULL"
                    + " AND app_code = ?",
                Long.class,
                userId,
                code);
    return n != null && n > 0;
  }

  private Map<String, Object> policyRow(Long appId) {
    var rows =
        jdbc.queryForList(
            "SELECT keep_trail, trail_days, self_erase_mode FROM oidc_app_erasure_policy"
                + " WHERE app_id = ?",
            appId);
    return rows.isEmpty() ? null : rows.get(0);
  }

  private int days(Map<String, Object> row) {
    Integer days = row == null ? null : toInteger(row.get("trail_days"));
    return days == null ? props.retentionDays() : days;
  }

  private static Integer toInteger(Object value) {
    return value instanceof Number n ? n.intValue() : null;
  }

  private static String reason(String text) {
    if (text == null || text.isBlank())
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "reason_required");
    String clean = text.strip();
    if (clean.length() > MAX_REASON || clean.chars().anyMatch(c -> c < 0x20 && c != '\n'))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_reason");
    return clean;
  }

  private static int rows(Map<String, Object> trail) {
    return trail.get("accesos") instanceof List<?> list ? list.size() : 0;
  }

  private static String actor() {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    return auth == null || auth.getName() == null ? "SYSTEM" : auth.getName();
  }

  private static Timestamp ts(Instant instant) {
    return instant == null ? null : Timestamp.from(instant);
  }

  private static String iso(Timestamp timestamp) {
    return timestamp == null ? null : timestamp.toInstant().toString();
  }

  static String sha256(String content) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(content.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 not available", e);
    }
  }

  private static ResponseStatusException notFound() {
    return new ResponseStatusException(HttpStatus.NOT_FOUND, "not_found");
  }
}
