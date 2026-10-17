package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OutboxProperties;
import java.util.List;
import org.junit.jupiter.api.Test;

class OutboxDispatcherTest {
  @Test
  void pollingSurvivesDatabaseFailureAndHonorsMaintenanceSwitch() {
    var store = mock(OutboxStore.class);
    var properties = new OutboxProperties();
    var dispatcher = new OutboxDispatcher(store, List.of(), properties);
    properties.setWorkerEnabled(false);
    dispatcher.poll();
    verifyNoInteractions(store);
    properties.setWorkerEnabled(true);
    when(store.due())
        .thenThrow(new IllegalStateException("private DB details"))
        .thenReturn(List.of());
    assertDoesNotThrow(dispatcher::poll);
    assertDoesNotThrow(dispatcher::poll);
    verify(store, times(2)).due();
  }

  @Test
  void brokenHandlerDoesNotStarveOtherDeliveryInTheBatch() {
    var store = mock(OutboxStore.class);
    var handler = mock(OutboxHandler.class);
    when(handler.eventType()).thenReturn("event");
    when(store.due()).thenReturn(List.of("one", "two", "claimed-elsewhere"));
    var one = new OutboxStore.Delivery("one", "event", "{}", "lease1", 1);
    var two = new OutboxStore.Delivery("two", "event", "{}", "lease2", 1);
    when(store.claim("one")).thenReturn(one);
    when(store.claim("two")).thenReturn(two);
    when(handler.deliver(one)).thenThrow(new IllegalArgumentException("invalid payload"));
    when(handler.deliver(two)).thenReturn(OutboxStore.Result.delivered());
    new OutboxDispatcher(store, List.of(handler), new OutboxProperties()).poll();
    verify(store).complete(one, OutboxStore.Result.retry("HANDLER_FAILURE"));
    verify(store).complete(two, OutboxStore.Result.delivered());
  }
}
