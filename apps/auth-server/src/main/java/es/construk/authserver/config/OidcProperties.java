package es.construk.authserver.config;

import es.construk.authserver.util.OAuthUris;
import jakarta.annotation.PostConstruct;
import java.util.List;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "oidc")
@Getter
@Setter
public class OidcProperties {
  private String issuer;
  private String adminAudience = "GLOBAL_ADMIN";
  private List<String> allowedOrigins = List.of();
  private es.construk.authserver.data.internal.AccessTokenFormat accessTokenFormat =
      es.construk.authserver.data.internal.AccessTokenFormat.OPAQUE;
  private List<String> provisioningClients = List.of();
  private long opSessionMaxLifetimeSeconds = 2_592_000;
  private long jwtAccessTokenMaxLifetimeSeconds = 300;
  /** HMAC key used only to create new stable pairwise-subject mappings; blank disables pairwise. */
  private String pairwiseSubjectSecret;

  @PostConstruct
  void validate() {
    if (jwtAccessTokenMaxLifetimeSeconds < 60 || jwtAccessTokenMaxLifetimeSeconds > 3_600)
      throw new IllegalArgumentException(
          "oidc.jwt-access-token-max-lifetime-seconds must be between 60 and 3600");
    if (opSessionMaxLifetimeSeconds < 60 || opSessionMaxLifetimeSeconds > 2_592_000)
      throw new IllegalArgumentException(
          "oidc.op-session-max-lifetime-seconds must be between 60 and 2592000");
    if (accessTokenFormat == null
        || accessTokenFormat == es.construk.authserver.data.internal.AccessTokenFormat.INHERIT)
      throw new IllegalArgumentException("oidc.access-token-format must be OPAQUE or JWT");
    if (!OAuthUris.isSafeRedirect(issuer)
        || (!issuer.startsWith("https://") && !issuer.startsWith("http://"))
        || java.net.URI.create(issuer).getRawQuery() != null
        || issuer.endsWith("/")) {
      throw new IllegalArgumentException(
          "oidc.issuer must be HTTPS (HTTP only for loopback), without query or trailing slash");
    }
    if (adminAudience == null || adminAudience.isBlank())
      throw new IllegalArgumentException("oidc.admin-audience is required");
    if (pairwiseSubjectSecret != null
        && !pairwiseSubjectSecret.isBlank()
        && pairwiseSubjectSecret.getBytes(java.nio.charset.StandardCharsets.UTF_8).length < 32)
      throw new IllegalArgumentException(
          "oidc.pairwise-subject-secret must contain at least 32 UTF-8 bytes");
    for (String origin : allowedOrigins) {
      if (!OAuthUris.isSafeRedirect(origin))
        throw new IllegalArgumentException("Invalid OIDC origin");
      var uri = java.net.URI.create(origin);
      if ((uri.getPath() != null && !uri.getPath().isEmpty()) || uri.getRawQuery() != null) {
        throw new IllegalArgumentException("OIDC origins must contain only scheme, host and port");
      }
    }
  }

  public boolean supportsPairwiseSubjects() {
    return pairwiseSubjectSecret != null
        && !pairwiseSubjectSecret.isBlank()
        && pairwiseSubjectSecret.getBytes(java.nio.charset.StandardCharsets.UTF_8).length >= 32;
  }
}
