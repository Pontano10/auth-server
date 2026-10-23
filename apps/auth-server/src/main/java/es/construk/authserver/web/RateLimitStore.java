package es.construk.authserver.web;

import java.time.Duration;

/** Atomic fixed-window counters shared by all auth-server instances. */
public interface RateLimitStore {
  boolean allow(String keyDigest, int limit, Duration window);

  int trackedKeys();
}
