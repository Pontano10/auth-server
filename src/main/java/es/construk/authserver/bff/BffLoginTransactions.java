package es.construk.authserver.bff;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/** Shared, single-use server-side transactions between BFF login start and callback. */
public interface BffLoginTransactions {
  int MAX_PENDING = 10_000;
  Duration LIFETIME = Duration.ofSeconds(BffCookies.TRANSACTION_MAX_AGE_SECONDS);

  String start(Transaction transaction);

  Optional<Transaction> consume(String id);

  Instant now();

  void purgeExpired();

  /** OAuth transaction secrets never appear in logs. */
  record Transaction(
      String state,
      String nonce,
      String codeVerifier,
      String returnTo,
      boolean stepUp,
      Instant startedAt) {
    @Override
    public String toString() {
      return "Transaction[redacted]";
    }
  }
}
