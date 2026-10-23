package es.construk.authserver.config;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "identity.factor-recovery")
@Getter
@Setter
public class FactorRecoveryProperties {
  private boolean enabled = true;
  private int codeCount = 10;
  private int codeLifetimeDays = 365;

  @PostConstruct
  void validate() {
    if (codeCount < 5 || codeCount > 20 || codeLifetimeDays < 1 || codeLifetimeDays > 365)
      throw new IllegalArgumentException("Invalid factor recovery limits");
  }
}
