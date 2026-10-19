package es.construk.authserver.bff;

import es.construk.authserver.util.TokenDigests;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Pending logins between `/login` and `/callback`; each one can be consumed only once. */
@Component
public class BffLoginTransactions {
  static final int MAX_PENDING = 10_000;
  static final Duration LIFETIME = Duration.ofSeconds(BffCookies.TRANSACTION_MAX_AGE_SECONDS);

  /** Server-side half of a login; the browser only holds the transaction id. */
  public record Transaction(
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

  private final Map<String, Transaction> pending = new ConcurrentHashMap<>();
  private final Clock clock;

  @Autowired
  public BffLoginTransactions() {
    this(Clock.systemUTC());
  }

  BffLoginTransactions(Clock clock) {
    this.clock = clock;
  }

  /** Stores a transaction and returns its id for the transaction cookie. */
  public String start(Transaction transaction) {
    purgeExpired();
    if (pending.size() >= MAX_PENDING) throw new IllegalStateException("Too many pending logins");
    String id = InMemoryBffSessionStore.newId();
    pending.put(TokenDigests.digest(id), transaction);
    return id;
  }

  /** Removes and returns a live transaction; a second call with the same id finds nothing. */
  public Optional<Transaction> consume(String id) {
    if (id == null || !TokenDigests.isCredential(id) || id.length() != 43) return Optional.empty();
    Transaction transaction = pending.remove(TokenDigests.digest(id));
    if (transaction == null
        || !clock.instant().isBefore(transaction.startedAt().plus(LIFETIME))) {
      return Optional.empty();
    }
    return Optional.of(transaction);
  }

  Instant now() {
    return clock.instant();
  }

  @Scheduled(fixedDelay = 60_000)
  void purgeExpired() {
    Instant limit = clock.instant().minus(LIFETIME);
    pending.values().removeIf(t -> !t.startedAt().isAfter(limit));
  }
}
