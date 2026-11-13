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
  private final Map<String, Pending> pending = new ConcurrentHashMap<>();
  private final Clock clock;

  public InMemoryBffLoginTransactions() {
    this(Clock.systemUTC());
  }

  InMemoryBffLoginTransactions(Clock clock) {
    this.clock = clock;
  }

  @Override
  public synchronized String start(String sourceHash, Transaction transaction) {
    if (sourceHash == null || !sourceHash.matches("[0-9a-f]{64}"))
      throw new IllegalArgumentException("Invalid login source");
    purgeExpired();
    long sourcePending = pending.values().stream().filter(p -> sourceHash.equals(p.sourceHash())).count();
    if (sourcePending >= MAX_PENDING_PER_SOURCE) throw new CapacityExceededException(true);
    if (pending.size() >= MAX_PENDING) throw new CapacityExceededException(false);
    String id = InMemoryBffSessionStore.newId();
    pending.put(TokenDigests.digest(id), new Pending(sourceHash, transaction));
    return id;
  }

  @Override
  public Optional<Transaction> consume(String id) {
    if (id == null || !TokenDigests.isCredential(id) || id.length() != 43) return Optional.empty();
    Pending entry = pending.remove(TokenDigests.digest(id));
    if (entry == null || !clock.instant().isBefore(entry.transaction().startedAt().plus(LIFETIME)))
      return Optional.empty();
    return Optional.of(entry.transaction());
  }

  @Override
  public Instant now() {
    return clock.instant();
  }

  @Override
  @Scheduled(fixedDelay = 60_000)
  public synchronized void purgeExpired() {
    Instant limit = clock.instant().minus(LIFETIME);
    pending.values().removeIf(p -> !p.transaction().startedAt().isAfter(limit));
  }

  private record Pending(String sourceHash, Transaction transaction) {}
}
