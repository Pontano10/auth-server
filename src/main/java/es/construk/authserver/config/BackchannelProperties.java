package es.construk.authserver.config;

import java.util.List;
import java.util.Map;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/** Trusted operator configuration, never supplied by a client registration. */
@Configuration
@ConfigurationProperties(prefix = "oidc.backchannel")
@Getter
@Setter
public class BackchannelProperties {
  // Exact HTTPS origins -> explicitly permitted numeric addresses. No ambient DNS or proxy.
  private Map<String, List<String>> destinations = Map.of();
}
