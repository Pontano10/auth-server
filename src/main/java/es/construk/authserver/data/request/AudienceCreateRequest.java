package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AudienceCreateRequest(
        @NotBlank @Size(max = 255) String aud,
        @Size(max = 255) String description
) {}

