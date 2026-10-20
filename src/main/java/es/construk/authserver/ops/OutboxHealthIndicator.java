package es.construk.authserver.ops;

import es.construk.authserver.jpa.repository.OutboxEventRepository;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

/**
 * The outbox must be readable for the dispatcher to work. A backlog does not make the instance
 * unready (a mail outage must not take the OP out of the balancer); it is alerted from metrics.
 */
@Component("outbox")
public class OutboxHealthIndicator implements HealthIndicator {
  private final OutboxEventRepository events;

  public OutboxHealthIndicator(OutboxEventRepository events) {
    this.events = events;
  }

  @Override
  public Health health() {
    return Health.up()
        .withDetail("pending", events.countByStatus("PENDING"))
        .withDetail("dead", events.countByStatus("DEAD"))
        .build();
  }
}
