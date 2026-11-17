package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.repository.AppWebhookRepository;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

/**
 * Encola eventos de ciclo de vida de usuario (P2.14) en la outbox, en la misma transacción que el
 * cambio. Solo para aplicaciones con webhook activo y a las que la persona está vinculada.
 */
@Service
@RequiredArgsConstructor
public class UserLifecycleEvents {
  public static final String TYPE = "APP_USER_EVENT";
  public static final String BLOCKED = "user.blocked";
  public static final String UNBLOCKED = "user.unblocked";
  public static final String DELETED = "user.deleted";
  public static final String EMAIL_CHANGED = "user.email_changed";
  public static final String EMAIL_VERIFIED = "user.email_verified";

  /** Alcance de un bloqueo: la cuenta entera o solo la aplicación que recibe el evento. */
  public static final String SCOPE_ACCOUNT = "account";

  public static final String SCOPE_APP = "app";

  /**
   * Cuerpo mínimo, sin datos personales: identificador, tipo, instante (segundos y milisegundos,
   * para ordenar dos cambios del mismo segundo), persona, aplicación y, en bloqueos, el alcance.
   * Campos aditivos respecto a la primera versión: {@code timeMs} y {@code scope}.
   */
  @com.fasterxml.jackson.annotation.JsonInclude(
      com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
  public record Payload(
      String id, String type, long time, String sub, String app, Long timeMs, String scope) {}

  private final AppWebhookRepository webhooks;
  private final AppUserLinks links;
  private final OutboxStore outbox;
  private final ObjectMapper json;

  /** A todas las aplicaciones vinculadas hoy a la persona. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publish(String userId, String type) {
    publish(userId, type, links.appsOf(userId).values(), null);
  }

  /** Bloqueo o desbloqueo de la cuenta entera, a todas las aplicaciones vinculadas. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishAccount(String userId, String type) {
    publish(userId, type, links.appsOf(userId).values(), SCOPE_ACCOUNT);
  }

  /** A las aplicaciones indicadas (p. ej. las vinculadas antes de borrar sus roles). */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publish(String userId, String type, Collection<App> apps) {
    publish(userId, type, apps, null);
  }

  /** A las aplicaciones indicadas, con el alcance del bloqueo cuando lo hay. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publish(String userId, String type, Collection<App> apps, String scope) {
    Map<Long, App> distinct = new LinkedHashMap<>();
    apps.forEach(a -> distinct.put(a.getId(), a));
    for (App app : distinct.values()) {
      var hook = webhooks.findById(app.getId()).orElse(null);
      if (hook == null || !hook.isEnabled() || hook.getUrl() == null) continue;
      String id = UUID.randomUUID().toString();
      Instant now = Instant.now();
      var payload =
          new Payload(
              id, type, now.getEpochSecond(), userId, app.getCode(), now.toEpochMilli(), scope);
      outbox.enqueue(TYPE + ":" + id, TYPE, json.writeValueAsString(payload), true);
    }
  }
}
