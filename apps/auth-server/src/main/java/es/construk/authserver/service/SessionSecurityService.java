package es.construk.authserver.service;

import es.construk.authserver.data.request.SessionSecurityUpdateRequest;
import es.construk.authserver.data.response.SessionSecurityResponse;
import es.construk.authserver.jpa.entity.SessionSecurityEntity;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.SessionSecurityRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Seguridad de sesión en tres niveles: el cliente manda, si no la aplicación, si no el global. */
@Service
@RequiredArgsConstructor
public class SessionSecurityService {
  static final String GLOBAL = "global";
  static final int DEFAULT_MAX_SECONDS = 43_200;
  static final int DEFAULT_IDLE_SECONDS = 900;
  private static final int MIN_SECONDS = 60;
  private static final int MAX_SECONDS = 2_592_000;

  private final SessionSecurityRepository settings;
  private final AppRepository apps;
  private final ClientRepository clients;
  private final es.construk.authserver.config.OidcProperties properties;
  private final AuditLogService audit;

  /** Valor efectivo y su origen para un ajuste. */
  record Resolved(int seconds, String source) {}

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
    return view("client:" + clientId, appOf(clientId), clientId);
  }

  @Transactional
  public SessionSecurityResponse updateGlobal(SessionSecurityUpdateRequest request) {
    if (request.maxSeconds() == null || request.idleSeconds() == null)
      throw bad("El nivel global necesita duración máxima e inactividad.");
    save(GLOBAL, request);
    audit(null, request);
    return global();
  }

  @Transactional
  public SessionSecurityResponse updateApp(String appCode, SessionSecurityUpdateRequest request) {
    requireApp(appCode);
    save("app:" + appCode, request);
    audit(appCode, request);
    return app(appCode);
  }

  @Transactional
  public SessionSecurityResponse updateClient(
      String clientId, SessionSecurityUpdateRequest request) {
    String appCode = appOf(clientId);
    save("client:" + clientId, request);
    auditClient(clientId, appCode, request);
    return client(clientId);
  }

  private void audit(String appCode, SessionSecurityUpdateRequest request) {
    audit.record(
        "UPDATE_SESSION_SECURITY",
        appCode == null ? "GLOBAL" : "APP",
        appCode == null ? "global" : appCode,
        appCode,
        describe(request));
  }

  private void auditClient(String clientId, String appCode, SessionSecurityUpdateRequest request) {
    audit.record("UPDATE_SESSION_SECURITY", "CLIENT", clientId, appCode, describe(request));
  }

  private static String describe(SessionSecurityUpdateRequest request) {
    return "max=" + request.maxSeconds() + ";idle=" + request.idleSeconds();
  }

  /** Valores efectivos de un cliente: lo que /authorize debe aplicar. */
  @Transactional(readOnly = true)
  public EffectiveSession effectiveFor(String clientId) {
    String appCode =
        clients
            .findById(clientId)
            .map(c -> c.getApp() == null ? null : c.getApp().getCode())
            .orElse(null);
    return effective(appCode, clientId);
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

  private EffectiveSession effective(String appCode, String clientId) {
    return new EffectiveSession(
        resolve(appCode, clientId, true).seconds(), resolve(appCode, clientId, false).seconds());
  }

  private SessionSecurityResponse view(String scopeId, String appCode, String clientId) {
    Optional<SessionSecurityEntity> own = settings.findById(scopeId);
    Resolved max = resolve(appCode, clientId, true);
    Resolved idle = resolve(appCode, clientId, false);
    int rank = SessionSecurityLevels.rank(max.seconds(), idle.seconds());
    List<String> warnings = new ArrayList<>();
    if (clientId != null || appCode != null) {
      String parentApp = clientId != null ? appCode : null;
      int parent =
          SessionSecurityLevels.rank(
              resolve(parentApp, null, true).seconds(), resolve(parentApp, null, false).seconds());
      if (rank < parent)
        warnings.add(
            "Este "
                + (clientId != null ? "cliente" : "ajuste")
                + " queda en "
                + SessionSecurityLevels.name(rank)
                + ", por debajo de "
                + SessionSecurityLevels.name(parent)
                + " que daría el nivel superior.");
    }
    long maxCeiling = properties.getOpSessionMaxLifetimeSeconds();
    if (max.seconds() > maxCeiling)
      warnings.add(
          "El servidor limita la duración máxima a "
              + SessionSecurityLevels.duration((int) maxCeiling)
              + " (OIDC_OP_SESSION_MAX_LIFETIME_SECONDS); un valor mayor no tiene efecto hasta subir ese límite.");
    return new SessionSecurityResponse(
        scopeId,
        own.map(SessionSecurityEntity::getSessionMaxSeconds).orElse(null),
        own.map(SessionSecurityEntity::getSessionIdleSeconds).orElse(null),
        max.seconds(),
        max.source(),
        (int) Math.min(max.seconds(), maxCeiling),
        idle.seconds(),
        idle.source(),
        SessionSecurityLevels.name(rank),
        rank >= 3 ? null : SessionSecurityLevels.name(rank + 1),
        SessionSecurityLevels.improvements(max.seconds(), idle.seconds()),
        warnings);
  }

  private Resolved resolve(String appCode, String clientId, boolean max) {
    if (clientId != null) {
      Integer value = value("client:" + clientId, max);
      if (value != null) return new Resolved(value, "CLIENT");
    }
    if (appCode != null) {
      Integer value = value("app:" + appCode, max);
      if (value != null) return new Resolved(value, "APP");
    }
    Integer global = value(GLOBAL, max);
    return new Resolved(
        global != null ? global : max ? DEFAULT_MAX_SECONDS : DEFAULT_IDLE_SECONDS, "GLOBAL");
  }

  private Integer value(String scopeId, boolean max) {
    return settings
        .findById(scopeId)
        .map(s -> max ? s.getSessionMaxSeconds() : s.getSessionIdleSeconds())
        .orElse(null);
  }

  private void save(String scopeId, SessionSecurityUpdateRequest request) {
    check(request.maxSeconds());
    check(request.idleSeconds());
    if (request.maxSeconds() != null
        && request.idleSeconds() != null
        && request.idleSeconds() > request.maxSeconds())
      throw bad("La inactividad no puede superar la duración máxima.");
    if (!GLOBAL.equals(scopeId) && request.maxSeconds() == null && request.idleSeconds() == null) {
      settings.deleteById(scopeId);
      return;
    }
    SessionSecurityEntity entity =
        settings.findById(scopeId).orElseGet(() -> new SessionSecurityEntity(scopeId));
    entity.setSessionMaxSeconds(request.maxSeconds());
    entity.setSessionIdleSeconds(request.idleSeconds());
    entity.setUpdatedAt(Instant.now());
    settings.save(entity);
  }

  private static void check(Integer seconds) {
    if (seconds != null && (seconds < MIN_SECONDS || seconds > MAX_SECONDS))
      throw bad("Los valores deben estar entre 1 minuto y 30 días.");
  }

  private void requireApp(String appCode) {
    apps.findByCode(appCode)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));
  }

  private String appOf(String clientId) {
    var client =
        clients
            .findById(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    return client.getApp() == null ? null : client.getApp().getCode();
  }

  private static ResponseStatusException bad(String message) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
  }
}
