package es.construk.authserver.data.request;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;

public record CoordinateCardPolicyUpdateRequest(
        @Min(1) int rowCount,
        @Min(1) int colCount,
        @NotBlank String rowLabels,
        @Min(1) int colStart,
        @Min(1) int valueLength,
        @NotBlank String alphabet
) {
}

