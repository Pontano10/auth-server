package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.AppWebhook;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AppWebhookRepository;
import es.construk.authserver.security.SecretEnvelope;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Configuración del webhook de eventos de usuario por aplicación (P2.14). */
@Service
@RequiredArgsConstructor
public class AdminAppWebhookService {
  /** Tras rotar, el secreto anterior sigue firmando este tiempo para que el receptor migre. */
  static final Duration ROLLOVER = Duration.ofHours(24);

  /** {@code secret} solo viaja en la respuesta que genera el primer secreto; nunca en {@link #get}. */
  public record View(
      boolean enabled,
      String url,
      boolean hasSecret,
      Instant secretRotatedAt,
      String secret,
      boolean roleEvents) {}

  public record Rotated(String secret, Instant previousValidUntil) {}

  private final AppRepository apps;
  private final AppWebhookRepository webhooks;
  private final BackchannelDestinationPolicy destinations;
  private final SecretEnvelope envelope;
  private final AuditLogService audit;
  private final SecureRandom random = new SecureRandom();

  @Transactional(readOnly = true)
  public View get(String appCode) {
    // Read-only: PostgreSQL refuses SELECT ... FOR UPDATE in a read-only transaction.
    var app =
        apps.findByCode(appCode)
            .filter(a -> !"GLOBAL".equals(a.getCode()))
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Aplicación no encontrada"));
    return webhooks.findById(app.getId()).map(AdminAppWebhookService::view)
        .orElse(new View(false, null, false, null, null, false));
  }

  /** Activar exige una URL permitida por el operador y genera el secreto la primera vez. */
  @Transactional
  public View configure(String appCode, boolean enabled, String url) {
    return configure(appCode, enabled, url, null);
  }

  /**
   * {@code roleEvents} (P2.27) añade los eventos de roles; {@code null} conserva el valor actual,
   * para que un cliente anterior que solo envía {@code enabled} y {@code url} no lo apague.
   */
  @Transactional
  public View configure(String appCode, boolean enabled, String url, Boolean roleEvents) {
    var app = app(appCode);
    String clean = url == null || url.isBlank() ? null : url.trim();
    if (enabled && clean == null)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "La URL es obligatoria para activar");
    if (clean != null) {
      if (clean.length() > 500) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "URL demasiado larga");
      try {
        destinations.validate(clean);
      } catch (IllegalArgumentException ex) {
        throw new ResponseStatusException(
            HttpStatus.UNPROCESSABLE_ENTITY, "El destino no está permitido por el operador");
      }
    }
    var hook = webhooks.findById(app.getId()).orElseGet(AppWebhook::new);
    hook.setAppId(app.getId());
    hook.setEnabled(enabled);
    hook.setUrl(clean);
    if (roleEvents != null) hook.setRoleEvents(roleEvents);
    hook.setUpdatedAt(Instant.now());
    String firstSecret = null;
    if (enabled && hook.getSecretCurrent() == null) {
      firstSecret = newSecret();
      hook.setSecretCurrent(envelope.seal(firstSecret, context(app.getId())));
      hook.setSecretRotatedAt(Instant.now());
    }
    webhooks.save(hook);
    audit.record(
        "CONFIGURE_APP_WEBHOOK",
        "APP",
        appCode,
        appCode,
        "enabled=" + enabled + ",roleEvents=" + hook.isRoleEvents());
    var v = view(hook);
    return new View(
        v.enabled(), v.url(), v.hasSecret(), v.secretRotatedAt(), firstSecret, v.roleEvents());
  }

  /** Devuelve el secreto nuevo una sola vez; el anterior sigue válido durante {@link #ROLLOVER}. */
  @Transactional
  public Rotated rotate(String appCode) {
    var app = app(appCode);
    var hook =
        webhooks
            .findById(app.getId())
            .filter(h -> h.getUrl() != null)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.CONFLICT, "Configura primero el webhook"));
    String secret = newSecret();
    Instant now = Instant.now();
    hook.setSecretPrevious(hook.getSecretCurrent());
    hook.setPreviousValidUntil(hook.getSecretCurrent() == null ? null : now.plus(ROLLOVER));
    hook.setSecretCurrent(envelope.seal(secret, context(app.getId())));
    hook.setSecretRotatedAt(now);
    hook.setUpdatedAt(now);
    webhooks.save(hook);
    audit.record("ROTATE_APP_WEBHOOK_SECRET", "APP", appCode, appCode, null);
    return new Rotated(secret, hook.getPreviousValidUntil());
  }

  static String context(Long appId) {
    return "app-webhook:" + appId;
  }

  private String newSecret() {
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    return "whsec_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static View view(AppWebhook h) {
    return new View(
        h.isEnabled(),
        h.getUrl(),
        h.getSecretCurrent() != null,
        h.getSecretRotatedAt(),
        null,
        h.isRoleEvents());
  }

  /**
   * Locks the app row, so two admins configuring or rotating at once are serialised: the second
   * sees the first's secret (no lost rollover) and a first activation cannot collide on the key.
   */
  private es.construk.authserver.jpa.entity.App app(String code) {
    return apps.findByCodeForUpdate(code)
        .filter(a -> !"GLOBAL".equals(a.getCode()))
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Aplicación no encontrada"));
  }
}
