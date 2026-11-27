package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AdminUserCreateRequest(
    @Size(max = 64) String userId,
    @NotBlank @Size(max = 64)
        @jakarta.validation.constraints.Pattern(regexp = es.construk.authserver.security.UsernamePolicy.REGEX)
        String username,
    @jakarta.validation.constraints.Email @Size(max = 254) String email,
    Boolean requireMfa,
    @jakarta.validation.constraints.Pattern(regexp = "EMAIL_CODE|COORDINATE_CARD") @Size(max = 20)
        String mfaMethod,
    @Size(max = 128) String tempPassword) {
  public AdminUserCreateRequest {
    username = username == null ? null : username.strip();
    email = email == null ? null : email.strip().toLowerCase(java.util.Locale.ROOT);
  }
}
