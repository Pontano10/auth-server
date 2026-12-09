package es.construk.authserver.bff;

import static org.junit.jupiter.api.Assertions.*;

import java.time.*;
import java.util.List;
import org.junit.jupiter.api.Test;

class InMemoryBffSessionStoreTest {
  private final MutableClock clock = new MutableClock(Instant.parse("2026-10-19T10:00:00Z"));
  private final InMemoryBffSessionStore store =
      new InMemoryBffSessionStore(Duration.ofMinutes(30), clock);

  private BffSession session(String sub, String sid) {
    Instant now = clock.instant();
    return new BffSession(
        sub, sid, sub, sub, List.of("pwd"), now,
        new BffSession.Tokens("at", now.plusSeconds(60), "rt", "id"),
        "csrf", now, now, now.plus(Duration.ofHours(8)));
  }

  @Test
  void oneAccountKeepsAtMostItsQuotaAndTheOldestSessionEndsFirst() {
    String first = store.create(session("alice", "s0"));
    clock.advance(Duration.ofSeconds(1));
    for (int i = 1; i < BffSessionStore.MAX_SESSIONS_PER_SUBJECT; i++) {
      store.create(session("alice", "s" + i));
      clock.advance(Duration.ofSeconds(1));
    }
    String bob = store.create(session("bob", "b"));
    assertTrue(store.find(first).isPresent(), "within the quota nothing ends");
    String newest = store.create(session("alice", "s-new"));
    assertTrue(store.find(first).isEmpty(), "the oldest session of the account ends");
    assertTrue(store.find(newest).isPresent());
    assertTrue(store.find(bob).isPresent(), "other accounts are untouched");
    assertEquals(BffSessionStore.MAX_SESSIONS_PER_SUBJECT + 1, store.size());
  }

  @Test
  void identifiersAreRandomAndOnlyTheHashIsAKey() {
    String a = store.create(session("alice", "s1"));
    String b = store.create(session("alice", "s1"));
    assertNotEquals(a, b);
    assertEquals(43, a.length());
    assertTrue(store.find(a).isPresent());
    assertTrue(store.find("x").isEmpty());
    assertTrue(store.find(null).isEmpty());
    assertTrue(store.find(a.substring(1) + "A").isEmpty());
    assertEquals("Tokens[redacted]", session("a", "s").tokens().toString());
  }

  @Test
  void aNullAmrListBecomesAnImmutableEmptyList() {
    Instant now = clock.instant();
    BffSession withoutAmr =
        new BffSession(
            "alice",
            "sid",
            "alice",
            "Alice",
            null,
            now,
            new BffSession.Tokens("at", now, "rt", "id"),
            "csrf",
            now,
            now,
            now.plusSeconds(60));

    assertEquals(List.of(), withoutAmr.amr());
    assertThrows(UnsupportedOperationException.class, () -> withoutAmr.amr().add("pwd"));
  }

  @Test
  void idleAndAbsoluteLimitsEndTheSession() {
    String id = store.create(session("alice", "s1"));
    clock.advance(Duration.ofMinutes(29));
    assertTrue(store.find(id).isPresent(), "activity refreshes the idle timer");
    clock.advance(Duration.ofMinutes(29));
    assertTrue(store.find(id).isPresent());
    clock.advance(Duration.ofMinutes(31));
    assertTrue(store.find(id).isEmpty(), "idle timeout");
    assertEquals(0, store.size());

    String longLived = store.create(session("bob", "s2"));
    for (int i = 0; i < 17; i++) {
      clock.advance(Duration.ofMinutes(29));
      store.find(longLived);
    }
    assertTrue(store.find(longLived).isEmpty(), "absolute limit of 8 hours");
  }

  @Test
  void rotationInvalidatesTheOldIdentifierAtOnce() {
    String old = store.create(session("alice", "s1"));
    String rotated = store.rotate(old).orElseThrow();
    assertNotEquals(old, rotated);
    assertTrue(store.find(old).isEmpty());
    assertTrue(store.find(rotated).isPresent());
    assertTrue(store.rotate(old).isEmpty(), "an old or injected id is never promoted");
    assertTrue(store.rotate(InMemoryBffSessionStore.newId()).isEmpty());
  }

  @Test
  void eachSessionKeepsItsOwnIdleLimitAcrossRotationAndRefresh() {
    var original = session("alice", "s1");
    String shortId = store.create(new BffSession(original.sub(), original.sid(), null, null,
        List.of(), null, original.tokens(), "csrf", original.createdAt(), original.lastSeenAt(),
        original.expiresAt(), 60L));
    String longId = store.create(new BffSession(original.sub(), original.sid(), null, null,
        List.of(), null, original.tokens(), "csrf", original.createdAt(), original.lastSeenAt(),
        original.expiresAt(), 7_200L));
    shortId = store.rotate(shortId).orElseThrow();
    var updated = store.update(shortId, s -> s.withTokens(new BffSession.Tokens("at2", null, "rt2", null)))
        .orElseThrow();
    assertEquals(60L, updated.idleTimeoutSeconds());
    assertEquals(original.expiresAt(), updated.expiresAt());
    clock.advance(Duration.ofSeconds(60));
    assertTrue(store.find(shortId).isEmpty(), "expires exactly at the configured idle limit");
    clock.advance(Duration.ofMinutes(28));
    assertTrue(store.find(longId).isPresent());
    // DA-33: the environment's 30 minutes cap a longer profile.
    clock.advance(Duration.ofMinutes(31));
    store.purgeExpired();
    assertTrue(store.find(longId).isEmpty(), "a profile cannot exceed the environment's 30 minutes");
  }

  @Test
  void updateAndBackChannelDeletionWorkOnLiveSessions() {
    String a = store.create(session("alice", "s1"));
    String b = store.create(session("alice", "s2"));
    String c = store.create(session("bob", "s3"));
    var updated =
        store.update(a, s -> s.withTokens(new BffSession.Tokens("at2", null, "rt2", "id")));
    assertEquals("at2", updated.orElseThrow().tokens().accessToken());
    assertEquals(1, store.deleteBySid("s1"));
    assertTrue(store.find(a).isEmpty());
    assertEquals(0, store.deleteBySid("s1"), "repeated delivery is harmless");
    assertEquals(1, store.deleteBySub("alice"));
    assertTrue(store.find(b).isEmpty());
    assertTrue(store.find(c).isPresent());
    assertEquals(0, store.deleteBySid(null));
    store.delete(c);
    assertEquals(0, store.size());
  }

  static final class MutableClock extends Clock {
    private Instant now;

    MutableClock(Instant now) {
      this.now = now;
    }

    void advance(Duration d) {
      now = now.plus(d);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
