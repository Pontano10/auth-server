package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record EndpointPolicyUpsertRequest(
        @NotBlank @Size(max = 10) String httpMethod,
        @NotBlank @Size(max = 255) String pathPattern,
        @Size(max = 512) String description,
        Boolean enabled
) {}
