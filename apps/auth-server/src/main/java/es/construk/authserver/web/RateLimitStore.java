package es.construk.authserver.web;

import java.time.Duration;

/** Atomic fixed-window counters shared by all auth-server instances. */
public interface RateLimitStore {
  /** Result of a rate-limit check, including the seconds until the active window expires. */
  record Decision(boolean allowed, long retryAfterSeconds) {}

  boolean allow(String keyDigest, int limit, Duration window);

  /**
   * Checks a bucket and reports a retry delay. Implementations with window state should override
   * this to return the remaining time; the default preserves compatibility with simpler stores.
   */
  default Decision check(String keyDigest, int limit, Duration window) {
    boolean allowed = allow(keyDigest, limit, window);
    return new Decision(allowed, allowed ? 0 : Math.max(1, window.toSeconds()));
  }

  /** Forgets a bucket, for limits that count failures only (a success clears them). */
  default void reset(String keyDigest) {}

  int trackedKeys();
}
