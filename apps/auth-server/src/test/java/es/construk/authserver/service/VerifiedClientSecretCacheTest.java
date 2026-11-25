package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class VerifiedClientSecretCacheTest {
  private final MutableClock clock = new MutableClock();

  @Test
  void remembersOnlyTheExactClientHashAndSecretUntilTheTtlExpires() {
    var cache = new VerifiedClientSecretCache(Duration.ofMinutes(5), 10, clock);
    assertTrue(cache.enabled());
    assertFalse(cache.contains("client", "hash", "secret"));

    cache.remember("client", "hash", "secret");
    assertTrue(cache.contains("client", "hash", "secret"));
    assertFalse(cache.contains("client", "hash", "other"));
    assertFalse(cache.contains("client", "rotated", "secret"));
    assertFalse(cache.contains("other", "hash", "secret"));
    // Length-prefixed fields: moving characters between fields is a different entry.
    assertFalse(cache.contains("clien", "thash", "secret"));

    clock.advance(Duration.ofMinutes(5));
    assertFalse(cache.contains("client", "hash", "secret"));
    assertEquals(0, cache.size());
  }

  @Test
  void staysBoundedDroppingExpiredEntriesFirstAndClearingWhenStillFull() {
    var cache = new VerifiedClientSecretCache(Duration.ofMinutes(1), 2, clock);
    cache.remember("a", "h", "s");
    clock.advance(Duration.ofSeconds(30));
    cache.remember("b", "h", "s");
    clock.advance(Duration.ofSeconds(31));
    // "a" has expired: it is dropped to make room and "b" survives.
    cache.remember("c", "h", "s");
    assertEquals(2, cache.size());
    assertTrue(cache.contains("b", "h", "s"));
    assertTrue(cache.contains("c", "h", "s"));

    // Full with live entries: the cache is cleared rather than growing.
    cache.remember("d", "h", "s");
    assertEquals(1, cache.size());
    assertFalse(cache.contains("b", "h", "s"));
    assertTrue(cache.contains("d", "h", "s"));
  }

  @Test
  void zeroTtlDisablesTheCacheAndInvalidSettingsAreRejected() {
    var disabled = VerifiedClientSecretCache.disabled();
    assertFalse(disabled.enabled());
    disabled.remember("client", "hash", "secret");
    assertFalse(disabled.contains("client", "hash", "secret"));
    assertEquals(0, disabled.size());

    assertTrue(new VerifiedClientSecretCache(Duration.ofMinutes(5), 1000).enabled());
    assertThrows(
        IllegalArgumentException.class, () -> new VerifiedClientSecretCache(null, 1, clock));
    assertThrows(
        IllegalArgumentException.class,
        () -> new VerifiedClientSecretCache(Duration.ofSeconds(-1), 1, clock));
    assertThrows(
        IllegalArgumentException.class,
        () -> new VerifiedClientSecretCache(Duration.ofHours(2), 1, clock));
    assertThrows(
        IllegalArgumentException.class,
        () -> new VerifiedClientSecretCache(Duration.ofMinutes(1), 0, clock));
  }

  private static final class MutableClock extends Clock {
    private Instant now = Instant.parse("2026-11-25T19:00:00Z");

    void advance(Duration duration) {
      now = now.plus(duration);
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
