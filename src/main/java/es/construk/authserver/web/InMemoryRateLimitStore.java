package es.construk.authserver.web;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.function.LongSupplier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/** Bounded single-node implementation for tests and the explicit local profile. */
@Component
@ConditionalOnProperty(name = "app.shared-state.mode", havingValue = "memory")
public class InMemoryRateLimitStore implements RateLimitStore {
  private record Bucket(long startsAt, int count) {}

  private static final int MAX_BUCKETS = 10_000;
  private final LinkedHashMap<String, Bucket> buckets = new LinkedHashMap<>(16, 0.75f, true);
  private final LongSupplier nanoTime;

  public InMemoryRateLimitStore() {
    this(System::nanoTime);
  }

  InMemoryRateLimitStore(LongSupplier nanoTime) {
    this.nanoTime = java.util.Objects.requireNonNull(nanoTime);
  }

  @Override
  public synchronized boolean allow(String keyDigest, int limit, Duration window) {
    long now = nanoTime.getAsLong();
    long windowNanos = window.toNanos();
    Bucket bucket = buckets.get(keyDigest);
    if (bucket == null && buckets.size() >= MAX_BUCKETS) {
      buckets.values().removeIf(b -> now - b.startsAt() >= windowNanos);
      var eldest = buckets.keySet().iterator();
      while (buckets.size() >= MAX_BUCKETS) {
        eldest.next();
        eldest.remove();
      }
    }
    if (bucket == null || now - bucket.startsAt() >= windowNanos) bucket = new Bucket(now, 0);
    if (bucket.count() >= limit) return false;
    buckets.put(keyDigest, new Bucket(bucket.startsAt(), bucket.count() + 1));
    return true;
  }

  @Override
  public synchronized int trackedKeys() {
    return buckets.size();
  }

  public synchronized void clear() {
    buckets.clear();
  }
}
