package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AppWebhookRepository;
import es.construk.authserver.security.SecretEnvelope;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

/**
 * Entrega de eventos de usuario al webhook de la aplicación (P2.14), desde la outbox: al menos una
 * vez, con reintentos. Cada intento firma con una marca de tiempo nueva; el identificador del
 * evento no cambia, para que el receptor deduplique.
 *
 * <p>Firma: {@code X-Auth-Signature: t=<segundos>,v1=<hex>[,v1=<hex>]} con
 * {@code HMAC-SHA256(secreto, t + "." + cuerpo)}. Durante una rotación van las dos firmas.
 */
@Service
@RequiredArgsConstructor
public class UserEventWebhookService implements OutboxHandler {
  private final AppRepository apps;
  private final AppWebhookRepository webhooks;
  private final SecretEnvelope envelope;
  private final BackchannelHttpClient http;
  private final ObjectMapper json;

  @Override
  public String eventType() {
    return UserLifecycleEvents.TYPE;
  }

  @Override
  public OutboxStore.Result deliver(OutboxStore.Delivery delivery) {
    var event = json.readValue(delivery.payload(), UserLifecycleEvents.Payload.class);
    var app = apps.findByCode(event.app()).orElse(null);
    var hook = app == null ? null : webhooks.findById(app.getId()).orElse(null);
    if (hook == null || !hook.isEnabled() || hook.getUrl() == null)
      return OutboxStore.Result.suppressed("WEBHOOK_DISABLED");

    if (UserLifecycleEvents.isRoleEvent(event.type()) && !hook.isRoleEvents())
      return OutboxStore.Result.suppressed("ROLE_EVENTS_DISABLED");

    Instant now = Instant.now();
    // The queued payload as is (null fields omitted): timeMs and scope are documented additive
    // fields and used to be dropped here; role events add role, previousRole and group.
    String payload = json.writeValueAsString(event);
    long t = now.getEpochSecond();

    StringBuilder signature = new StringBuilder("t=" + t);
    String context = AdminAppWebhookService.context(app.getId());
    try {
      signature.append(",v1=").append(sign(envelope.open(hook.getSecretCurrent(), context), t, payload));
      if (hook.getSecretPrevious() != null
          && hook.getPreviousValidUntil() != null
          && hook.getPreviousValidUntil().isAfter(now))
        signature
            .append(",v1=")
            .append(sign(envelope.open(hook.getSecretPrevious(), context), t, payload));
    } catch (RuntimeException ex) {
      return OutboxStore.Result.dead("SECRET_UNAVAILABLE");
    }
    Map<String, String> headers =
        Map.of("X-Auth-Event-Id", event.id(), "X-Auth-Signature", signature.toString());
    try {
      int code = http.postJson(hook.getUrl(), payload, headers);
      if (code >= 200 && code <= 299) return OutboxStore.Result.delivered();
      if (code == 408 || code == 429 || code >= 500 && code <= 599)
        return OutboxStore.Result.retry("HTTP_" + code);
      return OutboxStore.Result.dead("HTTP_" + code);
    } catch (IllegalArgumentException ex) {
      return OutboxStore.Result.dead("DESTINATION_BLOCKED");
    } catch (IOException ex) {
      return OutboxStore.Result.retry("NETWORK_FAILURE");
    }
  }

  public static String sign(String secret, long t, String body) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      return HexFormat.of().formatHex(mac.doFinal((t + "." + body).getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.GeneralSecurityException ex) {
      throw new IllegalStateException(ex);
    }
  }
}
