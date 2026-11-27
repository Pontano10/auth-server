package es.construk.authserver.bff;

import java.time.Instant;
import java.util.List;

/**
 * Server-side state of one BFF session (ADR 0018). Tokens never leave the server; the browser only
 * holds a random identifier whose hash keys the store.
 */
public record BffSession(
    String sub,
    String sid,
    String preferredUsername,
    String name,
    List<String> amr,
    Instant authTime,
    Tokens tokens,
    String csrfToken,
    Instant createdAt,
    Instant lastSeenAt,
    Instant expiresAt,
    Long idleTimeoutSeconds) {

  /** Payloads created before session profiles use the environment's idle timeout. */
  public BffSession(
      String sub, String sid, String preferredUsername, String name, List<String> amr,
      Instant authTime, Tokens tokens, String csrfToken, Instant createdAt,
      Instant lastSeenAt, Instant expiresAt) {
    this(sub, sid, preferredUsername, name, amr, authTime, tokens, csrfToken, createdAt,
        lastSeenAt, expiresAt, null);
  }

  public BffSession {
    amr = amr == null ? List.of() : List.copyOf(amr);
  }

  /** Tokens obtained from the OP for this session. */
  public record Tokens(
      String accessToken, Instant accessTokenExpiresAt, String refreshToken, String idToken) {
    @Override
    public String toString() {
      return "Tokens[redacted]";
    }
  }

  BffSession touch(Instant now) {
    return new BffSession(
        sub, sid, preferredUsername, name, amr, authTime, tokens, csrfToken, createdAt, now,
        expiresAt, idleTimeoutSeconds);
  }

  BffSession withTokens(Tokens newTokens) {
    return new BffSession(
        sub, sid, preferredUsername, name, amr, authTime, newTokens, csrfToken, createdAt,
        lastSeenAt, expiresAt, idleTimeoutSeconds);
  }

  Instant idleExpiresAt(java.time.Duration fallback) {
    return lastSeenAt.plus(idleTimeoutSeconds == null
        ? fallback : java.time.Duration.ofSeconds(idleTimeoutSeconds));
  }
}
