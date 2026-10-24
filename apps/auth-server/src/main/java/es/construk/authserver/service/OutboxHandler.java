package es.construk.authserver.service;

/** Additional transactional events can register their own delivery handler. */
public interface OutboxHandler {
  String eventType();

  OutboxStore.Result deliver(OutboxStore.Delivery delivery);
}
