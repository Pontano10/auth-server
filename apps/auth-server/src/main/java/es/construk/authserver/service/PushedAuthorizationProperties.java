package es.construk.authserver.service;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

/** Bounded PAR policy; the server supports PAR even when it does not require it globally. */
@Getter
@Setter
@Component
@Validated
@ConfigurationProperties(prefix = "auth.par")
public class PushedAuthorizationProperties {
  @Min(5)
  @Max(600)
  private int requestUriLifetimeSeconds = 90;

  @Min(1024)
  @Max(16384)
  private int maxRequestBytes = 16384;

  private boolean requirePushedAuthorizationRequests;
}
