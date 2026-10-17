package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;

public record KeyCreateRequest(
        @NotBlank String alg,
        boolean activate,
        boolean published
) {
}

