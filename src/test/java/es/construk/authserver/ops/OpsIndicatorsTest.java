package es.construk.authserver.ops;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.KeyRepository;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.boot.health.contributor.Status;

class OpsIndicatorsTest {
  static Key key(boolean published) {
    var key = new Key();
    key.setPublished(published);
    return key;
  }

  @Test
  void signingKeyNeedsExactlyOneActivePublishedKey() {
    var keys = mock(KeyRepository.class);
    var indicator = new SigningKeyHealthIndicator(keys);
    when(keys.findByActiveTrue()).thenReturn(List.of());
    assertEquals(Status.DOWN, indicator.health().getStatus());
    when(keys.findByActiveTrue()).thenReturn(List.of(key(true), key(true)));
    assertEquals(Status.DOWN, indicator.health().getStatus());
    when(keys.findByActiveTrue()).thenReturn(List.of(key(false)));
    assertEquals(Status.DOWN, indicator.health().getStatus());
    when(keys.findByActiveTrue()).thenReturn(List.of(key(true)));
    assertEquals(Status.UP, indicator.health().getStatus());
  }

  @Test
  void outboxBacklogDoesNotMakeTheInstanceUnready() {
    var events = mock(OutboxEventRepository.class);
    when(events.countByStatus("PENDING")).thenReturn(500L);
    var health = new OutboxHealthIndicator(events).health();
    assertEquals(Status.UP, health.getStatus());
    assertEquals(500L, health.getDetails().get("pending"));
  }

  @Test
  void oldestPendingAgeIsMeasuredAgainstTheClock() {
    var events = mock(OutboxEventRepository.class);
    var now = Instant.parse("2026-10-20T00:00:00Z");
    var metrics = new OutboxMetrics(events, Clock.fixed(now, ZoneOffset.UTC));
    when(events.oldestPendingSince()).thenReturn(Optional.empty());
    assertEquals(0d, metrics.oldestPendingSeconds());
    when(events.oldestPendingSince()).thenReturn(Optional.of(now.minusSeconds(90)));
    assertEquals(90d, metrics.oldestPendingSeconds());
    when(events.oldestPendingSince()).thenReturn(Optional.of(now.plusSeconds(5)));
    assertEquals(0d, metrics.oldestPendingSeconds());

    when(events.countByStatus("DEAD")).thenReturn(3L);
    var registry = new SimpleMeterRegistry();
    metrics.bindTo(registry);
    assertEquals(3d, registry.get("auth.outbox.events").tag("status", "dead").gauge().value());
  }
}
