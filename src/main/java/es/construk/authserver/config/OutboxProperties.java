package es.construk.authserver.config;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "identity.outbox")
@Getter
@Setter
public class OutboxProperties {
  private boolean workerEnabled = true;
  private int maxAttempts = 5;
  private int retrySeconds = 30;

  @PostConstruct
  void validate() {
    if (maxAttempts < 1 || maxAttempts > 10 || retrySeconds < 1 || retrySeconds > 3600)
      throw new IllegalArgumentException("Invalid identity outbox retry limits");
  }
}
