package es.construk.authserver.bff;

import es.construk.authserver.util.TokenDigests;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Explicit single-node/test implementation; production defaults to {@link JdbcBffLoginTransactions}. */
@Component
@ConditionalOnProperty(name = "app.shared-state.mode", havingValue = "memory")
public class InMemoryBffLoginTransactions implements BffLoginTransactions {
  private final Map<String, Transaction> pending = new ConcurrentHashMap<>();
  private final Clock clock;

  public InMemoryBffLoginTransactions() {
    this(Clock.systemUTC());
  }

  InMemoryBffLoginTransactions(Clock clock) {
    this.clock = clock;
  }

  @Override
  public String start(Transaction transaction) {
    purgeExpired();
    if (pending.size() >= MAX_PENDING) throw new IllegalStateException("Too many pending logins");
    String id = InMemoryBffSessionStore.newId();
    pending.put(TokenDigests.digest(id), transaction);
    return id;
  }

  @Override
  public Optional<Transaction> consume(String id) {
    if (id == null || !TokenDigests.isCredential(id) || id.length() != 43) return Optional.empty();
    Transaction transaction = pending.remove(TokenDigests.digest(id));
    if (transaction == null || !clock.instant().isBefore(transaction.startedAt().plus(LIFETIME)))
      return Optional.empty();
    return Optional.of(transaction);
  }

  @Override
  public Instant now() {
    return clock.instant();
  }

  @Override
  @Scheduled(fixedDelay = 60_000)
  public void purgeExpired() {
    Instant limit = clock.instant().minus(LIFETIME);
    pending.values().removeIf(t -> !t.startedAt().isAfter(limit));
  }
}
