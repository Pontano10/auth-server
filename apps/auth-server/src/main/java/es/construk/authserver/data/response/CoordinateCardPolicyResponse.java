package es.construk.authserver.data.response;

import java.time.Instant;

public record CoordinateCardPolicyResponse(
        int rowCount,
        int colCount,
        String rowLabels,
        int colStart,
        int valueLength,
        String alphabet,
        Instant updatedAt
) {
}

