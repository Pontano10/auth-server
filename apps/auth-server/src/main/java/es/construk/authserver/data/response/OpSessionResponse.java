package es.construk.authserver.data.response;

import java.time.Instant;

/** An OP browser session is independent of its established offline grants. */
public record OpSessionResponse(
    String id,
    String deviceLabel,
    Instant createdAt,
    Instant authenticatedAt,
    Instant lastSeenAt,
    Instant expiresAt,
    Instant absoluteExpiresAt,
    String state,
    Instant revokedAt,
    String revocationReason,
    boolean current,
    String description) {}
