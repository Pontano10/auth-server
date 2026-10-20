package es.construk.authserver.ops;

import es.construk.authserver.jpa.repository.OutboxEventRepository;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;
import java.time.Clock;
import java.time.Duration;
import org.springframework.stereotype.Component;

/** Outbox backlog for alerting; fixed series, no per-event or per-recipient tags. */
@Component
public class OutboxMetrics implements MeterBinder {
  private final OutboxEventRepository events;
  private final Clock clock;

  @org.springframework.beans.factory.annotation.Autowired
  public OutboxMetrics(OutboxEventRepository events) {
    this(events, Clock.systemUTC());
  }

  OutboxMetrics(OutboxEventRepository events, Clock clock) {
    this.events = events;
    this.clock = clock;
  }

  @Override
  public void bindTo(MeterRegistry registry) {
    for (String status : new String[] {"PENDING", "DEAD"})
      Gauge.builder("auth.outbox.events", events, e -> e.countByStatus(status))
          .tag("status", status.toLowerCase(java.util.Locale.ROOT))
          .description("Outbox events by status")
          .register(registry);
    Gauge.builder("auth.outbox.oldest.pending.age", this, OutboxMetrics::oldestPendingSeconds)
        .baseUnit("seconds")
        .description("Age of the oldest pending outbox event (0 when none)")
        .register(registry);
  }

  double oldestPendingSeconds() {
    return events
        .oldestPendingSince()
        .map(since -> (double) Math.max(0, Duration.between(since, clock.instant()).toSeconds()))
        .orElse(0d);
  }
}
