package es.construk.authserver.service;

import es.construk.authserver.config.OutboxProperties;
import es.construk.authserver.jpa.entity.OutboxEvent;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import java.time.Instant;
import java.util.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class OutboxStore {
  public record Delivery(
      String id, String type, String payload, String lease, int attempt, String eventKey) {
    public Delivery(String id, String type, String payload, String lease, int attempt) {
      this(id, type, payload, lease, attempt, null);
    }
  }

  /** Code of an event whose type no handler of this version knows. */
  public static final String UNKNOWN_EVENT = "UNKNOWN_EVENT";

  /** How long an unknown type waits between looks, and how long before it is given up. */
  static final long UNKNOWN_EVENT_DELAY_SECONDS = 300;

  static final java.time.Duration UNKNOWN_EVENT_MAX_AGE = java.time.Duration.ofDays(7);

  public record Result(boolean success, boolean retryable, String code) {
    public static Result delivered() {
      return new Result(true, false, null);
    }

    public static Result retry(String code) {
      return new Result(false, true, code);
    }

    public static Result dead(String code) {
      return new Result(false, false, code);
    }

    public static Result suppressed(String code) {
      return new Result(true, false, code);
    }
  }

  private final OutboxEventRepository events;
  private final OutboxProperties properties;
  private final AuditLogService audit;

  /** Caller serializes the aggregate; the unique event key is a second deduplication barrier. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void enqueue(String key, String type, String payload) {
    enqueue(key, type, payload, false);
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public void enqueue(String key, String type, String payload, boolean eraseOnCompletion) {
    if (events.findByEventKey(key).isPresent()) return;
    Instant now = events.databaseNow();
    var event = new OutboxEvent();
    event.setEventKey(key);
    event.setEventType(type);
    event.setPayload(payload);
    event.setCreatedAt(now);
    event.setAvailableAt(now);
    event.setEraseOnCompletion(eraseOnCompletion);
    events.save(event);
  }

  @Transactional(readOnly = true, propagation = Propagation.REQUIRES_NEW)
  public List<String> due() {
    return events.due(events.databaseNow(), PageRequest.of(0, 20));
  }

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public Delivery claim(String id) {
    // The database is the shared clock for all workers; host clock skew must not expire a lease.
    Instant now = events.databaseNow();
    String lease = UUID.randomUUID().toString();
    if (events.claim(id, lease, now, now.plusSeconds(60)) != 1) return null;
    var event = events.findById(id).orElseThrow();
    if (event.getAttempts() > properties.getMaxAttempts()) {
      finish(event, Result.dead("LEASE_EXHAUSTED"), events.databaseNow());
      return null;
    }
    return new Delivery(
        id,
        event.getEventType(),
        event.getPayload(),
        lease,
        event.getAttempts(),
        event.getEventKey());
  }

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void complete(Delivery delivery, Result result) {
    var event = events.findForUpdate(delivery.id()).orElseThrow();
    if (!"PENDING".equals(event.getStatus()) || !delivery.lease().equals(event.getLeaseToken()))
      return;
    finish(event, result, events.databaseNow());
  }

  private void finish(OutboxEvent event, Result result, Instant now) {
    event.setLeaseUntil(null);
    event.setLeaseToken(null);
    event.setLastError(result.code());
    if (UNKNOWN_EVENT.equals(result.code())
        && result.retryable()
        && event.getCreatedAt().plus(UNKNOWN_EVENT_MAX_AGE).isAfter(now)) {
      // Not this version's event: the look does not spend an attempt of the real handler.
      event.setAttempts(Math.max(0, event.getAttempts() - 1));
      event.setAvailableAt(now.plusSeconds(UNKNOWN_EVENT_DELAY_SECONDS));
      return;
    }
    if (result.success()) {
      event.setStatus(result.code() == null ? "DELIVERED" : "SUPPRESSED");
      event.setCompletedAt(now);
    } else if (result.retryable()
        && !UNKNOWN_EVENT.equals(result.code())
        && event.getAttempts() < properties.getMaxAttempts()) {
      long delay =
          Math.min(3600L, properties.getRetrySeconds() * (1L << (event.getAttempts() - 1)));
      event.setAvailableAt(now.plusSeconds(delay));
    } else {
      event.setStatus("DEAD");
      event.setCompletedAt(now);
      audit.record("OUTBOX_DEAD", "OUTBOX", event.getId(), null, result.code());
      log.error(
          "Identity outbox delivery exhausted: event={}, type={}, code={}",
          event.getId(),
          event.getEventType(),
          result.code());
    }
    if (!"PENDING".equals(event.getStatus()) && event.isEraseOnCompletion()) event.setPayload("");
  }
}
