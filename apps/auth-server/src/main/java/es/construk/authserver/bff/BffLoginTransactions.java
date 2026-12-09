package es.construk.authserver.bff;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/** Shared, single-use server-side transactions between BFF login start and callback. */
public interface BffLoginTransactions {
  int MAX_PENDING = 10_000;
  int MAX_PENDING_PER_SOURCE = 32;
  Duration LIFETIME = Duration.ofSeconds(BffCookies.TRANSACTION_MAX_AGE_SECONDS);

  String start(String sourceHash, Transaction transaction);

  /** Admission failure, without logging a source address or transaction secret. */
  final class CapacityExceededException extends RuntimeException {
    private final boolean sourceLimit;

    public CapacityExceededException(boolean sourceLimit) {
      super("Too many pending logins");
      this.sourceLimit = sourceLimit;
    }

    public boolean sourceLimit() {
      return sourceLimit;
    }
  }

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
      Instant startedAt,
      String acrValues) {
    /** Without an `acr_values` request (the payload of an earlier version reads the same way). */
    public Transaction(
        String state, String nonce, String codeVerifier, String returnTo, boolean stepUp,
        Instant startedAt) {
      this(state, nonce, codeVerifier, returnTo, stepUp, startedAt, null);
    }

    @Override
    public String toString() {
      return "Transaction[redacted]";
    }
  }
}
