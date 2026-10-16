package es.construk.auth.rs;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Setter
@Getter
@ConfigurationProperties(prefix = "auth.server")
public class AuthProperties {

  /**
   * Issuer base URL, normalmente igual a "issuer" del discovery. Ej: https://auth.local/auth-server
   */
  private String issuer;

  private String clientId;
  private String clientSecret;

  /** Audience de este Resource Server: valor en la tabla oidc_aud.aud Ej: "test-api" */
  private String audience;

  /**
   * Path relativo al issuer para las políticas. Por defecto:
   * /audiences/{audience}/endpoint-policies
   */
  private String policyRelativePath = "/audiences/{audience}/endpoint-policies";

  private Duration connectTimeout = Duration.ofSeconds(2);
  private Duration readTimeout = Duration.ofSeconds(5);
  private boolean failClosed = true;
  private boolean useLastKnownGoodOnError = true;
  private Duration policyCacheTtl = Duration.ofMinutes(5);

  private List<String> allowedOrigins = List.of();

  public String buildPolicyUrl() {
    if (isBlank(issuer) || isBlank(audience)) {
      throw new IllegalStateException(
          "auth.server.issuer and auth.server.audience must be configured");
    }
    String normalizedIssuer = issuer.trim();
    var uri = java.net.URI.create(normalizedIssuer);
    boolean https = "https".equalsIgnoreCase(uri.getScheme());
    boolean loopbackHttp =
        "http".equalsIgnoreCase(uri.getScheme())
            && uri.getHost() != null
            && List.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost());
    if ((!https && !loopbackHttp)
        || uri.getHost() == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null) {
      throw new IllegalStateException(
          "auth.server.issuer must be HTTPS (HTTP only for loopback), without credentials, query or"
              + " fragment");
    }
    String normalizedAudience = audience.trim();
    String base =
        normalizedIssuer.endsWith("/")
            ? normalizedIssuer.substring(0, normalizedIssuer.length() - 1)
            : normalizedIssuer;

    String relativePath =
        isBlank(policyRelativePath)
            ? "/audiences/{audience}/endpoint-policies"
            : policyRelativePath;
    String encodedAudience =
        java.net.URLEncoder.encode(normalizedAudience, StandardCharsets.UTF_8).replace("+", "%20");
    String path = relativePath.replace("{audience}", encodedAudience);
    if (path.contains("..") || path.contains("?") || path.contains("#") || path.startsWith("//")) {
      throw new IllegalStateException("Invalid endpoint policy path");
    }
    if (!path.startsWith("/")) {
      path = "/" + path;
    }
    return base + path;
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
