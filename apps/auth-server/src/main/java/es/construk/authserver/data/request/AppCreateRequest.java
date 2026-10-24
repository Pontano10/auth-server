package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AppCreateRequest(
    @NotBlank @Size(max = 64) String code,
    @NotBlank @Size(max = 128) String name,
    @Size(max = 512) String description,
    String accessTokenFormat) {
  public AppCreateRequest(String code, String name, String description) {
    this(code, name, description, null);
  }
}
