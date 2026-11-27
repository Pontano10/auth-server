package es.construk.authserver.service;

import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.data.request.SessionSecurityUpdateRequest;
import es.construk.authserver.data.response.SessionSecurityResponse;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.SessionSecurityEntity;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.SessionSecurityRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Function;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Sesión en tres capas y cinco valores, resueltos cliente > aplicación > global:
 *
 * <ul>
 *   <li>Inicio único en el servidor: duración máxima e inactividad.
 *   <li>Sesión de la aplicación (token de refresco): duración máxima e inactividad; 0 = igual que
 *       el inicio único.
 *   <li>Token de acceso (el de identidad dura lo mismo).
 * </ul>
 *
 * Un perfil (Alta seguridad, Equilibrado, Recordarme, App móvil) rellena los cinco valores de una
 * vez. Un cliente anterior a los perfiles conserva sus columnas *_token_ttl («Personalizado») hasta
 * que se guarde su sesión desde esta vista.
 */
@Service
@RequiredArgsConstructor
public class SessionSecurityService {
  static final String GLOBAL = "global";
  static final int DEFAULT_MAX_SECONDS = Profile.BALANCED.max;
  static final int DEFAULT_IDLE_SECONDS = Profile.BALANCED.idle;
  static final int DEFAULT_ACCESS_SECONDS = Profile.BALANCED.access;
  static final String CUSTOM = "CUSTOM";
  private static final int MIN_SECONDS = 60;
  private static final int MAX_SECONDS = 2_592_000;
  private static final int MAX_APP_SECONDS = 7_776_000;
  private static final int MAX_ACCESS_SECONDS = 86_400;
  private static final int DAY = 86_400;

  private final SessionSecurityRepository settings;
  private final AppRepository apps;
  private final ClientRepository clients;
  private final es.construk.authserver.config.OidcProperties properties;
  private final AuditLogService audit;

  /** Perfiles con nombre; en la sesión de la aplicación, 0 = igual que el inicio único. */
  public enum Profile {
    HIGH_SECURITY(12 * 3600, 15 * 60, 0, 0, 300),
    BALANCED(DAY, 30 * 60, 0, 0, 300),
    REMEMBER_ME(30 * DAY, 7 * DAY, 0, 0, 300),
    MOBILE_APP(12 * 3600, 15 * 60, 90 * DAY, 30 * DAY, 300);

    final int max;
    final int idle;
    final int appMax;
    final int appIdle;
    final int access;

    Profile(int max, int idle, int appMax, int appIdle, int access) {
      this.max = max;
      this.idle = idle;
      this.appMax = appMax;
      this.appIdle = appIdle;
      this.access = access;
    }

    boolean matches(int max, int idle, int appMax, int appIdle, int access) {
      return this.max == max
          && this.idle == idle
          && this.appMax == appMax
          && this.appIdle == appIdle
          && this.access == access;
    }

    static Profile parse(String name) {
      try {
        return Profile.valueOf(name.trim().toUpperCase(Locale.ROOT));
      } catch (IllegalArgumentException e) {
        throw bad("Perfil desconocido: " + name);
      }
    }
  }

  /** Valor efectivo y su origen para un ajuste. */
  record Resolved(int seconds, String source) {}

  /** Duraciones con las que se emiten los tokens de un cliente. */
  public record TokenLifetimes(
      long accessSeconds, long idSeconds, long refreshMaxSeconds, long refreshIdleSeconds) {}

  @Transactional(readOnly = true)
  public SessionSecurityResponse global() {
    return view(GLOBAL, null, null);
  }

  @Transactional(readOnly = true)
  public SessionSecurityResponse app(String appCode) {
    requireApp(appCode);
    return view("app:" + appCode, appCode, null);
  }

  @Transactional(readOnly = true)
  public SessionSecurityResponse client(String clientId) {
    Client client = requireClient(clientId);
    return view("client:" + clientId, appOf(client), client);
  }

  @Transactional
  public SessionSecurityResponse updateGlobal(SessionSecurityUpdateRequest request) {
    SessionSecurityUpdateRequest values = expand(request);
    if (values.maxSeconds() == null || values.idleSeconds() == null)
      throw bad("El nivel global necesita duración máxima e inactividad.");
    save(GLOBAL, values);
    SessionSecurityResponse view = global();
    requireCoherent(view);
    audit(null, values, request.profile());
    return view;
  }

  @Transactional
  public SessionSecurityResponse updateApp(String appCode, SessionSecurityUpdateRequest request) {
    requireApp(appCode);
    SessionSecurityUpdateRequest values = expand(request);
    save("app:" + appCode, values);
    SessionSecurityResponse view = app(appCode);
    requireCoherent(view);
    audit(appCode, values, request.profile());
    return view;
  }

  @Transactional
  public SessionSecurityResponse updateClient(
      String clientId, SessionSecurityUpdateRequest request) {
    return importClientSettings(clientId, request, true);
  }

  /** Import keeps the legacy token mode when explicitly supplied by a configuration document. */
  @Transactional
  public SessionSecurityResponse importClientSettings(
      String clientId, SessionSecurityUpdateRequest request, boolean inherited) {
    Client client = requireClient(clientId);
    String appCode = appOf(client);
    SessionSecurityUpdateRequest values = expand(request);
    save("client:" + clientId, values);
    client.setTokenLifetimesInherited(inherited);
    SessionSecurityResponse view = view("client:" + clientId, appCode, client);
    requireCoherent(view);
    // The previous version reads these columns: keep them equal to what is issued now.
    if (inherited) {
      client.setAccessTokenTtl(view.effectiveAccessSeconds());
      client.setIdTokenTtl(view.effectiveAccessSeconds());
      client.setRefreshTokenTtl(view.effectiveAppMaxSeconds());
    }
    clients.save(client);
    audit.record(
        "UPDATE_SESSION_SECURITY", "CLIENT", clientId, appCode, describe(values, request.profile()));
    return view;
  }

  /** Own values preserve inheritance; a missing global row exports the configured defaults. */
  @Transactional(readOnly = true)
  public SessionSecurityUpdateRequest exportSettings(String scopeId) {
    SessionSecurityEntity row = settings.findById(scopeId).orElse(null);
    if (row == null)
      return GLOBAL.equals(scopeId)
          ? new SessionSecurityUpdateRequest(DEFAULT_MAX_SECONDS, DEFAULT_IDLE_SECONDS, 0, 0,
              DEFAULT_ACCESS_SECONDS, null)
          : new SessionSecurityUpdateRequest(null, null, null, null, null, null);
    return new SessionSecurityUpdateRequest(row.getSessionMaxSeconds(), row.getSessionIdleSeconds(),
        row.getAppMaxSeconds(), row.getAppIdleSeconds(), row.getAccessSeconds(), null);
  }

  /** Canonical own values, also for imports that name a profile instead of five durations. */
  public SessionSecurityUpdateRequest normalizeSettings(SessionSecurityUpdateRequest request) {
    var values = expand(request);
    return new SessionSecurityUpdateRequest(values.maxSeconds(), values.idleSeconds(),
        values.appMaxSeconds(), values.appIdleSeconds(), values.accessSeconds(), null);
  }

  private void audit(String appCode, SessionSecurityUpdateRequest request, String profile) {
    audit.record(
        "UPDATE_SESSION_SECURITY",
        appCode == null ? "GLOBAL" : "APP",
        appCode == null ? "global" : appCode,
        appCode,
        describe(request, profile));
  }

  private static String describe(SessionSecurityUpdateRequest request, String profile) {
    return (profile == null ? "" : "profile=" + profile.trim().toUpperCase(Locale.ROOT) + ";")
        + "max="
        + request.maxSeconds()
        + ";idle="
        + request.idleSeconds()
        + ";appMax="
        + request.appMaxSeconds()
        + ";appIdle="
        + request.appIdleSeconds()
        + ";access="
        + request.accessSeconds();
  }

  /** Valores efectivos de un cliente: lo que /authorize debe aplicar. */
  @Transactional(readOnly = true)
  public EffectiveSession effectiveFor(String clientId) {
    String appCode =
        clients
            .findById(clientId)
            .map(c -> c.getApp() == null ? null : c.getApp().getCode())
            .orElse(null);
    return new EffectiveSession(
        resolve(appCode, clientId, SessionSecurityEntity::getSessionMaxSeconds, DEFAULT_MAX_SECONDS)
            .seconds(),
        resolve(
                appCode,
                clientId,
                SessionSecurityEntity::getSessionIdleSeconds,
                DEFAULT_IDLE_SECONDS)
            .seconds());
  }

  /**
   * Duraciones de los tokens de un cliente. Un cliente anterior a los perfiles usa sus columnas
   * (refresco sin inactividad, como siempre); el resto, su perfil de sesión resuelto.
   */
  @Transactional(readOnly = true)
  public TokenLifetimes tokenLifetimes(Client client) {
    if (!client.isTokenLifetimesInherited())
      return new TokenLifetimes(
          client.getAccessTokenTtl(),
          client.getIdTokenTtl(),
          client.getRefreshTokenTtl(),
          client.getRefreshTokenTtl());
    Layers l = layers(appOf(client), client);
    return new TokenLifetimes(l.access.seconds(), l.access.seconds(), l.appMax(), l.appIdle());
  }

  /**
   * True si la sesión del navegador ya no vale para este cliente: pasó más tiempo que su duración
   * máxima desde el login, o más que su inactividad desde la última actividad. El cliente debe
   * volver a autenticarse.
   */
  @Transactional(readOnly = true)
  public boolean exceeded(
      String clientId, Instant authenticatedAt, Instant lastActivity, Instant now) {
    EffectiveSession limits = effectiveFor(clientId);
    boolean tooLong =
        authenticatedAt != null
            && Duration.between(authenticatedAt, now).getSeconds() > limits.maxSeconds();
    boolean idle =
        lastActivity != null
            && Duration.between(lastActivity, now).getSeconds() > limits.idleSeconds();
    return tooLong || idle;
  }

  public record EffectiveSession(int maxSeconds, int idleSeconds) {}

  /** The five resolved values of a scope; app settings keep 0 for «same as single sign-on». */
  private record Layers(
      Resolved max,
      Resolved idle,
      Resolved appMaxSetting,
      Resolved appIdleSetting,
      Resolved access,
      int enforcedMax,
      boolean legacy) {
    int appMax() {
      return appMaxSetting.seconds() == 0 ? enforcedMax : appMaxSetting.seconds();
    }

    int appIdle() {
      int raw = appIdleSetting.seconds() == 0 ? idle.seconds() : appIdleSetting.seconds();
      return Math.min(raw, appMax());
    }

    /** Settings with «same as single sign-on» written as 0, to compare with the profiles. */
    String profile() {
      int am = appMaxSetting.seconds() == max.seconds() ? 0 : appMaxSetting.seconds();
      int ai = appIdleSetting.seconds() == idle.seconds() ? 0 : appIdleSetting.seconds();
      if (legacy && am == ai && am != 0) ai = -1; // a legacy refresh token has no inactivity limit
      for (Profile p : Profile.values())
        if (p.matches(max.seconds(), idle.seconds(), am, ai, access.seconds())) return p.name();
      return CUSTOM;
    }
  }

  private Layers layers(String appCode, Client client) {
    String clientId = client == null ? null : client.getClientId();
    Resolved max =
        resolve(appCode, clientId, SessionSecurityEntity::getSessionMaxSeconds, DEFAULT_MAX_SECONDS);
    Resolved idle =
        resolve(
            appCode, clientId, SessionSecurityEntity::getSessionIdleSeconds, DEFAULT_IDLE_SECONDS);
    int enforcedMax = (int) Math.min(max.seconds(), properties.getOpSessionMaxLifetimeSeconds());
    if (client != null && !client.isTokenLifetimesInherited()) {
      int refresh = (int) client.getRefreshTokenTtl();
      return new Layers(
          max,
          idle,
          new Resolved(refresh, "CLIENT"),
          new Resolved(refresh, "CLIENT"),
          new Resolved((int) client.getAccessTokenTtl(), "CLIENT"),
          enforcedMax,
          true);
    }
    return new Layers(
        max,
        idle,
        resolve(appCode, clientId, SessionSecurityEntity::getAppMaxSeconds, 0),
        resolve(appCode, clientId, SessionSecurityEntity::getAppIdleSeconds, 0),
        resolve(appCode, clientId, SessionSecurityEntity::getAccessSeconds, DEFAULT_ACCESS_SECONDS),
        enforcedMax,
        false);
  }

  private SessionSecurityResponse view(String scopeId, String appCode, Client client) {
    Optional<SessionSecurityEntity> own = settings.findById(scopeId);
    Layers l = layers(appCode, client);
    int ssoRank = SessionSecurityLevels.rank(l.max.seconds(), l.idle.seconds());
    int appRank = SessionSecurityLevels.appRank(l.appMax(), l.appIdle());
    int rank = Math.min(ssoRank, appRank);
    List<String> improvements =
        new ArrayList<>(SessionSecurityLevels.improvements(l.max.seconds(), l.idle.seconds()));
    if (appRank < ssoRank)
      improvements.add(
          "La sesión de la aplicación ("
              + SessionSecurityLevels.duration(l.appMax())
              + ", inactividad "
              + SessionSecurityLevels.duration(l.appIdle())
              + ") deja el nivel en "
              + SessionSecurityLevels.name(appRank)
              + "; igualarla al inicio único lo sube.");
    List<String> warnings = new ArrayList<>();
    if (client != null || appCode != null) {
      String parentApp = client != null ? appCode : null;
      Layers parent = layers(parentApp, null);
      int parentRank =
          Math.min(
              SessionSecurityLevels.rank(parent.max.seconds(), parent.idle.seconds()),
              SessionSecurityLevels.appRank(parent.appMax(), parent.appIdle()));
      if (rank < parentRank)
        warnings.add(
            "Este "
                + (client != null ? "cliente" : "ajuste")
                + " queda en "
                + SessionSecurityLevels.name(rank)
                + ", por debajo de "
                + SessionSecurityLevels.name(parentRank)
                + " que daría el nivel superior.");
    }
    long maxCeiling = properties.getOpSessionMaxLifetimeSeconds();
    if (l.max.seconds() > maxCeiling)
      warnings.add(
          "El servidor limita la duración máxima a "
              + SessionSecurityLevels.duration((int) maxCeiling)
              + " (OIDC_OP_SESSION_MAX_LIFETIME_SECONDS); un valor mayor no tiene efecto hasta subir ese límite.");
    if (l.appMax() > l.enforcedMax)
      warnings.add(
          "La sesión de la aplicación dura más que el inicio único: la aplicación sigue abierta"
              + " aunque para entrar en otra haya que volver a identificarse.");
    if (l.legacy)
      warnings.add(
          "Este cliente conserva las duraciones de tokens que tenía antes de los perfiles"
              + " («Personalizado», el refresco sin inactividad). Al guardar aquí pasa a usar estos ajustes.");
    AccessTokenFormat format =
        client != null
            ? TokenPolicy.format(client, properties.getAccessTokenFormat())
            : properties.getAccessTokenFormat();
    int enforcedAccess =
        format == AccessTokenFormat.JWT
            ? (int) Math.min(l.access.seconds(), properties.getJwtAccessTokenMaxLifetimeSeconds())
            : l.access.seconds();
    if (enforcedAccess < l.access.seconds())
      warnings.add(
          "Con tokens JWT el servidor limita el token de acceso a "
              + SessionSecurityLevels.duration(enforcedAccess)
              + " (OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS): no se puede revocar antes de que caduque.");
    boolean machine =
        client != null
            && !client.getAllowedGrantTypes().isEmpty()
            && client.getAllowedGrantTypes().stream()
                .allMatch(g -> "client_credentials".equalsIgnoreCase(g.getGrantType()));
    return new SessionSecurityResponse(
        scopeId,
        own.map(SessionSecurityEntity::getSessionMaxSeconds).orElse(null),
        own.map(SessionSecurityEntity::getSessionIdleSeconds).orElse(null),
        l.max.seconds(),
        l.max.source(),
        l.enforcedMax,
        l.idle.seconds(),
        l.idle.source(),
        SessionSecurityLevels.name(rank),
        rank >= 3 ? null : SessionSecurityLevels.name(rank + 1),
        improvements,
        warnings,
        own.map(SessionSecurityEntity::getAppMaxSeconds).orElse(null),
        own.map(SessionSecurityEntity::getAppIdleSeconds).orElse(null),
        own.map(SessionSecurityEntity::getAccessSeconds).orElse(null),
        l.appMaxSetting.seconds(),
        l.appMaxSetting.source(),
        l.appMax(),
        l.appIdleSetting.seconds(),
        l.appIdleSetting.source(),
        l.appIdle(),
        l.access.seconds(),
        l.access.source(),
        enforcedAccess,
        l.profile(),
        own.map(SessionSecurityService::ownProfile).orElse(null),
        l.legacy,
        machine);
  }

  /** The profile a scope sets on its own: a name when its five values are one, else CUSTOM. */
  private static String ownProfile(SessionSecurityEntity row) {
    if (row.getSessionMaxSeconds() == null
        && row.getSessionIdleSeconds() == null
        && row.getAppMaxSeconds() == null
        && row.getAppIdleSeconds() == null
        && row.getAccessSeconds() == null) return null;
    if (row.getSessionMaxSeconds() == null
        || row.getSessionIdleSeconds() == null
        || row.getAppMaxSeconds() == null
        || row.getAppIdleSeconds() == null
        || row.getAccessSeconds() == null) return CUSTOM;
    for (Profile p : Profile.values())
      if (p.matches(
          row.getSessionMaxSeconds(),
          row.getSessionIdleSeconds(),
          row.getAppMaxSeconds(),
          row.getAppIdleSeconds(),
          row.getAccessSeconds())) return p.name();
    return CUSTOM;
  }

  private Resolved resolve(
      String appCode,
      String clientId,
      Function<SessionSecurityEntity, Integer> field,
      int fallback) {
    if (clientId != null) {
      Integer value = value("client:" + clientId, field);
      if (value != null) return new Resolved(value, "CLIENT");
    }
    if (appCode != null) {
      Integer value = value("app:" + appCode, field);
      if (value != null) return new Resolved(value, "APP");
    }
    Integer global = value(GLOBAL, field);
    return new Resolved(global != null ? global : fallback, "GLOBAL");
  }

  private Integer value(String scopeId, Function<SessionSecurityEntity, Integer> field) {
    return settings.findById(scopeId).map(field).orElse(null);
  }

  private static SessionSecurityUpdateRequest expand(SessionSecurityUpdateRequest request) {
    if (request == null) throw bad("Faltan los valores de la sesión.");
    if (request.profile() == null
        || request.profile().isBlank()
        || CUSTOM.equalsIgnoreCase(request.profile().trim())) return request;
    Profile p = Profile.parse(request.profile());
    return new SessionSecurityUpdateRequest(p.max, p.idle, p.appMax, p.appIdle, p.access, null);
  }

  private void save(String scopeId, SessionSecurityUpdateRequest request) {
    check(request.maxSeconds(), MAX_SECONDS, false, "Los valores deben estar entre 1 minuto y 30 días.");
    check(request.idleSeconds(), MAX_SECONDS, false, "Los valores deben estar entre 1 minuto y 30 días.");
    check(
        request.appMaxSeconds(),
        MAX_APP_SECONDS,
        true,
        "La sesión de la aplicación va de 1 minuto a 90 días (0 = igual que el inicio único).");
    check(
        request.appIdleSeconds(),
        MAX_APP_SECONDS,
        true,
        "La sesión de la aplicación va de 1 minuto a 90 días (0 = igual que el inicio único).");
    check(
        request.accessSeconds(),
        MAX_ACCESS_SECONDS,
        false,
        "El token de acceso dura entre 1 minuto y 1 día.");
    if (request.maxSeconds() != null
        && request.idleSeconds() != null
        && request.idleSeconds() > request.maxSeconds())
      throw bad("La inactividad no puede superar la duración máxima.");
    if (!GLOBAL.equals(scopeId)
        && request.maxSeconds() == null
        && request.idleSeconds() == null
        && request.appMaxSeconds() == null
        && request.appIdleSeconds() == null
        && request.accessSeconds() == null) {
      settings.deleteById(scopeId);
      return;
    }
    SessionSecurityEntity entity =
        settings.findById(scopeId).orElseGet(() -> new SessionSecurityEntity(scopeId));
    entity.setSessionMaxSeconds(request.maxSeconds());
    entity.setSessionIdleSeconds(request.idleSeconds());
    entity.setAppMaxSeconds(request.appMaxSeconds());
    entity.setAppIdleSeconds(request.appIdleSeconds());
    entity.setAccessSeconds(request.accessSeconds());
    entity.setUpdatedAt(Instant.now());
    settings.save(entity);
  }

  /** Okta's rule: access ≤ application inactivity ≤ application lifetime. */
  private static void requireCoherent(SessionSecurityResponse view) {
    if (view.effectiveAccessSeconds() > view.effectiveAppIdleSeconds())
      throw bad(
          "El token de acceso ("
              + SessionSecurityLevels.duration(view.effectiveAccessSeconds())
              + ") no puede durar más que la inactividad de la sesión de la aplicación ("
              + SessionSecurityLevels.duration(view.effectiveAppIdleSeconds())
              + ").");
    if (view.appIdleSetting() > 0
        && view.appMaxSetting() > 0
        && view.appIdleSetting() > view.appMaxSetting())
      throw bad("La inactividad de la sesión de la aplicación no puede superar su duración máxima.");
  }

  private static void check(Integer seconds, int max, boolean zero, String message) {
    if (seconds == null || (zero && seconds == 0)) return;
    if (seconds < MIN_SECONDS || seconds > max) throw bad(message);
  }

  private void requireApp(String appCode) {
    apps.findByCode(appCode)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));
  }

  private Client requireClient(String clientId) {
    return clients
        .findById(clientId)
        .orElseThrow(
            () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
  }

  private static String appOf(Client client) {
    return client.getApp() == null ? null : client.getApp().getCode();
  }

  private static ResponseStatusException bad(String message) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
  }
}
