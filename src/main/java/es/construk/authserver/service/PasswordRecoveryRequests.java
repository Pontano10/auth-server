package es.construk.authserver.service;

import es.construk.authserver.config.PasswordRecoveryProperties;
import es.construk.authserver.security.SecretEnvelope;
import java.time.Instant;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import tools.jackson.databind.ObjectMapper;

/** An encrypted, durable intent keeps account lookup and mail work outside the public request. */
@Service
@RequiredArgsConstructor
public class PasswordRecoveryRequests implements OutboxHandler {
  public static final String TYPE = "PASSWORD_RECOVERY_REQUEST";
  private final OutboxStore outbox;
  private final SecretEnvelope envelope;
  private final ObjectMapper json;
  private final PasswordRecoveryService recovery;
  private final PasswordRecoveryProperties settings;

  private record Request(String username, Instant requestedAt, Instant expiresAt) {
    @Override
    public String toString() {
      return "PasswordRecoveryRequest[redacted]";
    }
  }

  @Transactional
  public void enqueue(String username) {
    if (!settings.isEnabled()) return;
    String key = TYPE + ":" + UUID.randomUUID();
    var now = Instant.now();
    outbox.enqueue(
        key,
        TYPE,
        envelope.seal(
            json.writeValueAsString(
                new Request(username, now, now.plusSeconds(settings.getTokenLifetimeSeconds()))),
            context(key)),
        true);
  }

  @Override
  public String eventType() {
    return TYPE;
  }

  @Override
  @Transactional(propagation = Propagation.NEVER)
  public OutboxStore.Result deliver(OutboxStore.Delivery delivery) {
    if (delivery.eventKey() == null
        || !delivery.eventKey().matches(TYPE + ":[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"))
      return OutboxStore.Result.dead("RECOVERY_INTENT_INVALID");
    Request request;
    try {
      request =
          json.readValue(
              envelope.open(delivery.payload(), context(delivery.eventKey())), Request.class);
      if (request.username() == null
          || request.username().isBlank()
          || request.username().length() > 255)
        return OutboxStore.Result.dead("RECOVERY_INTENT_INVALID");
    } catch (RuntimeException ex) {
      return OutboxStore.Result.dead("RECOVERY_INTENT_INVALID");
    }
    return recovery.prepare(
            delivery.eventKey().substring(TYPE.length() + 1),
            request.username(),
            request.requestedAt(),
            request.expiresAt())
        ? OutboxStore.Result.delivered()
        : OutboxStore.Result.suppressed("RECOVERY_REQUEST_IGNORED");
  }

  private static String context(String key) {
    return "auth-server/password-recovery-request/v1/" + key;
  }
}
