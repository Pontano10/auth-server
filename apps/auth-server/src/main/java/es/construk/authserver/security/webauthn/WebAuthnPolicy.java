package es.construk.authserver.security.webauthn;

import com.webauthn4j.data.client.Origin;
import java.net.URI;
import java.util.Set;
import java.util.stream.Collectors;

/** Trusted deployment policy, never constructed from a browser response or forwarded headers. */
public record WebAuthnPolicy(String rpId, Set<String> origins, boolean loginRequiresUv) {
  public enum Purpose {
    REGISTRATION,
    AUTHENTICATION,
    PRIVILEGED_ACTION,
    RECOVERY_ENROLLMENT
  }

  public WebAuthnPolicy {
    if (rpId == null
        || rpId.length() > 253
        || !rpId.matches("[a-z0-9.-]+")
        || rpId.matches("[0-9.]+")
        || rpId.contains("..")) throw invalid();
    for (String label : rpId.split("\\.", -1))
      if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-"))
        throw invalid();
    if (origins == null || origins.isEmpty() || origins.size() > 8) throw invalid();
    for (String origin : origins) {
      if (origin == null) throw invalid();
      var uri = URI.create(origin);
      if (!"https".equals(uri.getScheme())
          || !rpId.equals(uri.getHost())
          || uri.getRawUserInfo() != null
          || !"".equals(uri.getRawPath())
          || uri.getRawQuery() != null
          || uri.getRawFragment() != null
          || uri.getPort() < -1
          || uri.getPort() == 0
          || uri.getPort() > 65535) throw invalid();
    }
    origins = Set.copyOf(origins);
  }

  public boolean requiresUv(Purpose purpose) {
    if (purpose == null) throw invalid();
    return purpose != Purpose.AUTHENTICATION || loginRequiresUv;
  }

  Set<Origin> trustedOrigins() {
    return origins.stream().map(Origin::new).collect(Collectors.toUnmodifiableSet());
  }

  private static IllegalArgumentException invalid() {
    return new IllegalArgumentException("Invalid WebAuthn relying-party policy");
  }
}
