package es.construk.authserver.data.response;

import java.time.Instant;

public record KeyResponse(
        String kid,
        String alg,
        boolean active,
        boolean published,
        Instant createdAt,
        Instant deactivatedAt,
        Instant retirableAt
) {
}

