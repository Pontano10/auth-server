package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record UserPasswordChangeRequest(
        @NotBlank @Size(min = 8, max = 256) String password,
        Boolean temporary
) {}
