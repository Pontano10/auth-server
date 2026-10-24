package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AppUpdateRequest(
    @NotBlank @Size(max = 128) String name,
    @Size(max = 512) String description,
    String accessTokenFormat) {
  public AppUpdateRequest(String name, String description) {
    this(name, description, null);
  }
}
