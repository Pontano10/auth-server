package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AdminUserCreateRequest(
    @Size(max = 64) String userId,
    @NotBlank @Size(max = 255) String username,
    @Size(max = 255) String email,
    Boolean requireMfa,
    @jakarta.validation.constraints.Pattern(regexp = "EMAIL_CODE|COORDINATE_CARD") @Size(max = 20)
        String mfaMethod,
    @Size(max = 255) String tempPassword) {}
