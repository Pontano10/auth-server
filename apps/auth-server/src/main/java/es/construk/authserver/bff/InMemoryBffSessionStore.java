package es.construk.authserver.bff;

import es.construk.authserver.util.TokenDigests;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;

/** Node-local {@link BffSessionStore}; a restart signs the portal out (ADR 0018). */
@Component
@ConditionalOnProperty(name = "app.shared-state.mode", havingValue = "memory")
public class InMemoryBffSessionStore implements BffSessionStore {
  static final int MAX_SESSIONS = 10_000;

  private static final SecureRandom RANDOM = new SecureRandom();

  private final Map<String, BffSession> sessions = new ConcurrentHashMap<>();
  private final Duration idleTimeout;
  private final Clock clock;

  @org.springframework.beans.factory.annotation.Autowired
  public InMemoryBffSessionStore(BffPortalAdminProperties properties) {
    this(Duration.ofSeconds(properties.getIdleTimeoutSeconds()), Clock.systemUTC());
  }

  InMemoryBffSessionStore(Duration idleTimeout, Clock clock) {
    this.idleTimeout = idleTimeout;
    this.clock = clock;
  }

  /** 256-bit random identifier, URL-safe. */
  static String newId() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static String key(String rawId) {
    return TokenDigests.digest(rawId);
  }

  @Override
  public synchronized String create(BffSession session) {
    purgeExpired();
    evictOldest(session.sub());
    if (sessions.size() >= MAX_SESSIONS)
      throw new IllegalStateException("Too many BFF sessions");
    String rawId = newId();
    sessions.put(key(rawId), session);
    return rawId;
  }

  @Override
  public Optional<BffSession> find(String rawId) {
    if (!wellFormed(rawId)) return Optional.empty();
    Instant now = clock.instant();
    BffSession found =
        sessions.computeIfPresent(key(rawId), (k, s) -> live(s, now) ? s.touch(now) : null);
    return Optional.ofNullable(found);
  }

  @Override
  public Optional<String> rotate(String rawId) {
    if (!wellFormed(rawId)) return Optional.empty();
    BffSession session = sessions.remove(key(rawId));
    if (session == null || !live(session, clock.instant())) return Optional.empty();
    String newRawId = newId();
    sessions.put(key(newRawId), session.touch(clock.instant()));
    return Optional.of(newRawId);
  }

  @Override
  public Optional<BffSession> update(String rawId, UnaryOperator<BffSession> change) {
    if (!wellFormed(rawId)) return Optional.empty();
    Instant now = clock.instant();
    return Optional.ofNullable(
        sessions.computeIfPresent(key(rawId), (k, s) -> live(s, now) ? change.apply(s) : null));
  }

  @Override
  public void delete(String rawId) {
    if (wellFormed(rawId)) sessions.remove(key(rawId));
  }

  @Override
  public int deleteBySid(String sid) {
    if (sid == null) return 0;
    return removeIf(s -> sid.equals(s.sid()));
  }

  @Override
  public int deleteBySub(String sub) {
    if (sub == null) return 0;
    return removeIf(s -> sub.equals(s.sub()));
  }

  /** Leaves room for one more session of this subject (oldest first). */
  private void evictOldest(String sub) {
    if (sub == null) return;
    var own =
        sessions.entrySet().stream()
            .filter(e -> sub.equals(e.getValue().sub()))
            .sorted(java.util.Comparator.comparing(e -> e.getValue().createdAt()))
            .map(Map.Entry::getKey)
            .toList();
    for (int i = 0; i <= own.size() - MAX_SESSIONS_PER_SUBJECT; i++) sessions.remove(own.get(i));
  }

  @Scheduled(fixedDelay = 60_000)
  void purgeExpired() {
    Instant now = clock.instant();
    removeIf(s -> !live(s, now));
  }

  int size() {
    return sessions.size();
  }

  private int removeIf(java.util.function.Predicate<BffSession> condition) {
    int[] removed = {0};
    sessions
        .entrySet()
        .removeIf(
            e -> {
              boolean match = condition.test(e.getValue());
              if (match) removed[0]++;
              return match;
            });
    return removed[0];
  }

  private boolean live(BffSession s, Instant now) {
    return now.isBefore(s.expiresAt()) && now.isBefore(s.idleExpiresAt(idleTimeout));
  }

  private static boolean wellFormed(String rawId) {
    return rawId != null && rawId.matches("[A-Za-z0-9_-]{43}");
  }
}
