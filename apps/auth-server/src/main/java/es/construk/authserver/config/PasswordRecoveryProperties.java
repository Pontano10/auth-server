package es.construk.authserver.config;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "identity.recovery")
@Getter
@Setter
public class PasswordRecoveryProperties {
  private boolean enabled = true;
  private int tokenLifetimeSeconds = 900;
  private int resendSeconds = 60;
  private int requestsPerHour = 5;

  @PostConstruct
  void validate() {
    if (tokenLifetimeSeconds < 300
        || tokenLifetimeSeconds > 1800
        || resendSeconds < 30
        || resendSeconds > 3600
        || requestsPerHour < 1
        || requestsPerHour > 10)
      throw new IllegalArgumentException("Invalid password recovery limits");
  }
}
