package es.construk.authserver.data.response;

import java.time.Instant;

public record CoordinateCardStatusResponse(
        boolean exists,
        int activeVersion,
        Instant lastRotatedAt
) {
}

