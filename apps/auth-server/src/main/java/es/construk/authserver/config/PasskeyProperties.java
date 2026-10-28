package es.construk.authserver.config;

import es.construk.authserver.security.webauthn.WebAuthnPolicy;
import jakarta.annotation.PostConstruct;
import java.util.Set;
import lombok.*;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "identity.passkeys")
@Getter
@Setter
public class PasskeyProperties {
  private boolean enabled;
  private String rpId;
  private Set<String> origins = Set.of();
  private String name = "Identity";
  private boolean loginRequiresUv = true;
  private boolean passwordless;
  private int challengeLifetimeSeconds = 300;
  private int maxCredentials = 10;
  private int minimumIntervalSeconds = 5;
  private int ssoLifetimeSeconds = 300;

  public Set<String> getOrigins() {
    return Set.copyOf(origins);
  }

  public void setOrigins(Set<String> values) {
    if (values == null) throw new IllegalArgumentException("Origins required");
    origins = Set.copyOf(values);
  }

  @PostConstruct
  public void validate() {
    if (challengeLifetimeSeconds < 30
        || challengeLifetimeSeconds > 300
        || maxCredentials < 1
        || maxCredentials > 20
        || minimumIntervalSeconds < 1
        || minimumIntervalSeconds > 60
        || ssoLifetimeSeconds < 0
        || ssoLifetimeSeconds > 3600
        || name == null
        || name.isBlank()
        || name.length() > 64) throw new IllegalArgumentException("Invalid passkey configuration");
    if (enabled) policy();
  }

  public WebAuthnPolicy policy() {
    return new WebAuthnPolicy(rpId, origins, loginRequiresUv);
  }

  public String fingerprint() {
    return es.construk.authserver.security.webauthn.PasskeyHashes.hash(
        "passkeys-v1|" + rpId + "|" + origins.stream().sorted().toList() + "|" + loginRequiresUv);
  }
}
