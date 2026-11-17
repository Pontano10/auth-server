package es.construk.authserver.service;

import es.construk.authserver.config.OutboxProperties;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class OutboxDispatcher {
  private final OutboxStore store;
  private final List<OutboxHandler> handlers;
  private final OutboxProperties properties;

  @Scheduled(fixedDelayString = "${identity.outbox.poll-millis:1000}")
  @Transactional(propagation = Propagation.NEVER)
  public void poll() {
    if (!properties.isWorkerEnabled()) return;
    try {
      dispatch();
    } catch (RuntimeException ex) {
      log.error("Identity outbox polling failed ({})", ex.getClass().getSimpleName());
    }
  }

  /** Network I/O must never inherit a caller's database transaction. */
  @Transactional(propagation = Propagation.NEVER)
  public void dispatch() {
    for (String id : store.due()) {
      var delivery = store.claim(id);
      if (delivery == null) continue;
      OutboxStore.Result result;
      try {
        result =
            handlers.stream()
                .filter(h -> h.eventType().equals(delivery.type()))
                .findFirst()
                .map(h -> h.deliver(delivery))
                // Another version of the server may know this type (rolling deploy, rollback):
                // wait for it instead of killing the event.
                .orElseGet(() -> OutboxStore.Result.retry(OutboxStore.UNKNOWN_EVENT));
      } catch (RuntimeException ex) {
        // Class and event id only: messages may carry recipient data.
        log.warn(
            "Outbox handler failed for event {} ({}): {}",
            delivery.id(),
            delivery.type(),
            ex.getClass().getName());
        es.construk.authserver.ops.AuthMetrics.outboxHandlerFailure();
        result = OutboxStore.Result.retry("HANDLER_FAILURE");
      }
      store.complete(delivery, result);
    }
  }
}
