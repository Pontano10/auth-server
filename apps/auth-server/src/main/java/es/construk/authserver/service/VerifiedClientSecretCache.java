package es.construk.authserver.service;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Remembers, for a short time and only in this instance, that a client secret already matched its
 * stored Argon2 hash (PERF-01, P2.20). A confidential client sends the same secret on every token,
 * refresh, introspection and revocation call, and re-running Argon2 each time dominated the token
 * endpoint latency under load.
 *
 * <p>Safety properties:
 *
 * <ul>
 *   <li>Only successful verifications are remembered; a wrong secret always pays Argon2.
 *   <li>The entry key is an HMAC, under a random per-process key, of client id, <em>stored hash</em>
 *       and presented secret. Rotating the secret changes the stored hash, so old entries can never
 *       match again on any instance: no cross-instance invalidation is needed.
 *   <li>The secret itself is never stored, and the HMAC key never leaves memory.
 *   <li>Entries expire after {@code ttl}; {@code ttl = 0} disables the cache (previous behaviour).
 *   <li>The map is bounded: when full, expired entries are dropped and, if still full, it is
 *       cleared, which only costs extra Argon2 checks.
 * </ul>
 */
@Component
public class VerifiedClientSecretCache {
  static final Duration MAX_TTL = Duration.ofHours(1);
  private static final SecureRandom RANDOM = new SecureRandom();

  private final Duration ttl;
  private final int maxEntries;
  private final Clock clock;
  private final SecretKeySpec key;
  private final ConcurrentHashMap<String, Instant> entries = new ConcurrentHashMap<>();

  @Autowired
  public VerifiedClientSecretCache(
      @Value("${auth.client-auth.verified-secret-cache.ttl:5m}") Duration ttl,
      @Value("${auth.client-auth.verified-secret-cache.max-entries:1000}") int maxEntries) {
    this(ttl, maxEntries, Clock.systemUTC());
  }

  VerifiedClientSecretCache(Duration ttl, int maxEntries, Clock clock) {
    if (ttl == null || ttl.isNegative() || ttl.compareTo(MAX_TTL) > 0)
      throw new IllegalArgumentException("Verified client secret cache TTL must be between 0 and 1 h");
    if (maxEntries < 1)
      throw new IllegalArgumentException("Verified client secret cache size must be positive");
    this.ttl = ttl;
    this.maxEntries = maxEntries;
    this.clock = clock;
    byte[] random = new byte[32];
    RANDOM.nextBytes(random);
    this.key = new SecretKeySpec(random, "HmacSHA256");
  }

  /** Cache that never remembers anything: every verification runs Argon2. */
  public static VerifiedClientSecretCache disabled() {
    return new VerifiedClientSecretCache(Duration.ZERO, 1, Clock.systemUTC());
  }

  boolean enabled() {
    return !ttl.isZero();
  }

  /** True when this exact secret already matched this exact stored hash and has not expired. */
  boolean contains(String clientId, String storedHash, String secret) {
    if (!enabled()) return false;
    String entry = entryKey(clientId, storedHash, secret);
    Instant expiresAt = entries.get(entry);
    if (expiresAt == null) return false;
    if (!expiresAt.isAfter(clock.instant())) {
      entries.remove(entry, expiresAt);
      return false;
    }
    return true;
  }

  /** Records a successful Argon2 verification. Callers must only call this after a match. */
  void remember(String clientId, String storedHash, String secret) {
    if (!enabled()) return;
    Instant now = clock.instant();
    if (entries.size() >= maxEntries) {
      entries.values().removeIf(expiresAt -> !expiresAt.isAfter(now));
      if (entries.size() >= maxEntries) entries.clear();
    }
    entries.put(entryKey(clientId, storedHash, secret), now.plus(ttl));
  }

  int size() {
    return entries.size();
  }

  private String entryKey(String clientId, String storedHash, String secret) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(key);
      update(mac, clientId);
      update(mac, storedHash);
      update(mac, secret);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal());
    } catch (GeneralSecurityException ex) {
      throw new IllegalStateException("HmacSHA256 unavailable", ex);
    }
  }

  /** Length-prefixed so that ("ab","c") and ("a","bc") never collide. */
  private static void update(Mac mac, String value) {
    byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
    mac.update(
        new byte[] {
          (byte) (bytes.length >>> 24), (byte) (bytes.length >>> 16),
          (byte) (bytes.length >>> 8), (byte) bytes.length
        });
    mac.update(bytes);
  }
}
