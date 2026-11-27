package es.construk.authserver.data.request;

import jakarta.validation.constraints.Size;

public record AdminUserUpdateRequest(
    @Size(max = 255) String username,
    @jakarta.validation.constraints.Email @Size(max = 254) String email,
    Boolean requireMfa,
    @jakarta.validation.constraints.Pattern(regexp = "EMAIL_CODE|COORDINATE_CARD|WEBAUTHN|TOTP")
        @Size(max = 20)
        String mfaMethod,
    @Size(max = 128) String tempPassword) {
  public AdminUserUpdateRequest {
    email = email == null ? null : email.strip().toLowerCase(java.util.Locale.ROOT);
  }
}
