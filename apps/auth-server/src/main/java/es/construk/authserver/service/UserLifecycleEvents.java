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

  /**
   * AR-8: «Eliminar mi cuenta» quedó como petición a la administración de la aplicación (solo se
   * envía a aplicaciones que activaron ese modo en su política de borrado).
   */
  public static final String ERASURE_REQUESTED = "user.erasure_requested";

  /** AR-8: quién pidió el borrado en {@code user.deleted}: la propia persona o la administración. */
  public static final String ORIGIN_SELF = "self";

  public static final String ORIGIN_ADMIN = "admin";

  /**
   * Eventos de roles (P2.27). Solo se encolan si la aplicación los activó en su webhook
   * ({@code roleEvents}): un receptor anterior no recibe tipos que no conoce.
   */
  public static final String ROLES_CHANGED = "user.roles_changed";

  public static final String ROLE_CREATED = "role.created";
  public static final String ROLE_UPDATED = "role.updated";
  public static final String ROLE_DELETED = "role.deleted";
  public static final String GROUP_ROLES_CHANGED = "group.roles_changed";

  /** Tipos que dependen de {@code roleEvents}; el resto se envía siempre que el webhook esté activo. */
  public static boolean isRoleEvent(String type) {
    return ROLES_CHANGED.equals(type) || (type != null && (type.startsWith("role.") || type.startsWith("group.")));
  }

  /** Alcance de un bloqueo: la cuenta entera o solo la aplicación que recibe el evento. */
  public static final String SCOPE_ACCOUNT = "account";

  public static final String SCOPE_APP = "app";

  /**
   * Cuerpo mínimo, sin datos personales: identificador, tipo, instante (segundos y milisegundos,
   * para ordenar dos cambios del mismo segundo), persona, aplicación y, en bloqueos, el alcance.
   * Campos aditivos respecto a la primera versión: {@code timeMs} y {@code scope}; en eventos de
   * roles (P2.27), {@code role}, {@code previousRole} (renombrado) y {@code group} (slug), sin
   * {@code sub} cuando el cambio no es de una persona; en {@code user.deleted} (AR-8),
   * {@code origin} ({@code self} o {@code admin}).
   */
  @com.fasterxml.jackson.annotation.JsonInclude(
      com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
  public record Payload(
      String id,
      String type,
      long time,
      String sub,
      String app,
      Long timeMs,
      String scope,
      String role,
      String previousRole,
      String group,
      String origin) {}

  private final AppWebhookRepository webhooks;
  private final es.construk.authserver.jpa.repository.AppRepository appRepository;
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

  /** AR-8: borrado de la cuenta, con quién lo pidió, a las aplicaciones vinculadas antes de borrar. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishDeleted(String userId, Collection<App> apps, String origin) {
    Map<Long, App> distinct = new LinkedHashMap<>();
    apps.forEach(a -> distinct.put(a.getId(), a));
    for (App app : distinct.values()) enqueue(app, DELETED, userId, null, null, null, null, origin);
  }

  /** AR-8: la persona pidió eliminar su cuenta y la aplicación lo trata como petición. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishErasureRequested(String userId, App app) {
    enqueue(app, ERASURE_REQUESTED, userId, null, null, null, null, ORIGIN_SELF);
  }

  /** A las aplicaciones indicadas, con el alcance del bloqueo cuando lo hay. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publish(String userId, String type, Collection<App> apps, String scope) {
    Map<Long, App> distinct = new LinkedHashMap<>();
    apps.forEach(a -> distinct.put(a.getId(), a));
    for (App app : distinct.values()) enqueue(app, type, userId, scope, null, null, null, null);
  }

  /**
   * P2.27: cambiaron los roles directos de una persona en una aplicación, o los grupos que se los
   * dan. Va a esa aplicación aunque la persona ya no tenga ninguno de sus roles.
   */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishRolesChanged(String userId, App app) {
    enqueue(app, ROLES_CHANGED, userId, null, null, null, null, null);
  }

  /** Igual, por código de aplicación (servicios que no tienen la entidad a mano). */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishRolesChanged(String userId, String appCode) {
    appRepository.findByCode(appCode).ifPresent(app -> publishRolesChanged(userId, app));
  }

  /** Entró o salió de un grupo: avisa a cada aplicación cuyos roles da el grupo. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishMembershipChanged(es.construk.authserver.jpa.entity.UserGroup group, String userId) {
    Map<Long, App> distinct = new LinkedHashMap<>();
    group.getRoles().forEach(r -> distinct.put(r.getApp().getId(), r.getApp()));
    for (App app : distinct.values()) publishRolesChanged(userId, app);
  }

  /** P2.27: alta, cambio o baja de un rol del catálogo de la aplicación. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishRole(App app, String type, String role, String previousRole) {
    enqueue(app, type, null, null, role, previousRole, null, null);
  }

  /** P2.27: cambiaron los roles de esta aplicación que da un grupo (afecta a todos sus miembros). */
  @Transactional(propagation = Propagation.MANDATORY)
  public void publishGroupRoles(App app, String groupSlug) {
    enqueue(app, GROUP_ROLES_CHANGED, null, null, null, null, groupSlug, null);
  }

  private void enqueue(
      App app,
      String type,
      String userId,
      String scope,
      String role,
      String previousRole,
      String group,
      String origin) {
    if (app == null) return;
    var hook = webhooks.findById(app.getId()).orElse(null);
    if (hook == null || !hook.isEnabled() || hook.getUrl() == null) return;
    if (isRoleEvent(type) && !hook.isRoleEvents()) return;
    String id = UUID.randomUUID().toString();
    Instant now = Instant.now();
    var payload =
        new Payload(
            id,
            type,
            now.getEpochSecond(),
            userId,
            app.getCode(),
            now.toEpochMilli(),
            scope,
            role,
            previousRole,
            group,
            origin);
    outbox.enqueue(TYPE + ":" + id, TYPE, json.writeValueAsString(payload), true);
  }
}
