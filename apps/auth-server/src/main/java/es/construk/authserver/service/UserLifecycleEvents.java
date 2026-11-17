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

  /** Cuerpo mínimo, sin datos personales: identificador, tipo, instante y aplicación. */
  public record Payload(String id, String type, long time, String sub, String app) {}

  private final AppWebhookRepository webhooks;
  private final AppUserLinks links;
  private final OutboxStore outbox;
  private final ObjectMapper json;

  /** A todas las aplicaciones vinculadas hoy a la persona. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publish(String userId, String type) {
    publish(userId, type, links.appsOf(userId).values());
  }

  /** A las aplicaciones indicadas (p. ej. las vinculadas antes de borrar sus roles). */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publish(String userId, String type, Collection<App> apps) {
    Map<Long, App> distinct = new LinkedHashMap<>();
    apps.forEach(a -> distinct.put(a.getId(), a));
    for (App app : distinct.values()) {
      var hook = webhooks.findById(app.getId()).orElse(null);
      if (hook == null || !hook.isEnabled() || hook.getUrl() == null) continue;
      String id = UUID.randomUUID().toString();
      var payload = new Payload(id, type, Instant.now().getEpochSecond(), userId, app.getCode());
      outbox.enqueue(TYPE + ":" + id, TYPE, json.writeValueAsString(payload), true);
    }
  }
}
