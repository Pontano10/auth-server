package es.construk.authserver.data.request;

import es.construk.authserver.data.RecordCopies;

import java.util.List;

public record ProvisionUserRequest(
    @jakarta.validation.constraints.Size(max = 64) String sub,
    @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(max = 255)
        String username,
    @jakarta.validation.constraints.Email @jakarta.validation.constraints.Size(max = 255)
        String email,
    Boolean requireMfa,
    @jakarta.validation.constraints.Pattern(regexp = "EMAIL_CODE|COORDINATE_CARD") String mfaMethod,
    @jakarta.validation.constraints.Size(max = 128) String tempPassword,
    @jakarta.validation.constraints.Size(max = 100)
        List<
                @jakarta.validation.constraints.NotBlank
                @jakarta.validation.constraints.Size(max = 100) String>
            roles) {
  public ProvisionUserRequest {
    roles = RecordCopies.immutableList(roles);
  }
}
