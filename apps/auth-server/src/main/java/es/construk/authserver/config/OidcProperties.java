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
  /** Exact, pre-registered public client IDs that are HTTPS Client ID Metadata Document URLs. */
  private String clientIdMetadataDocumentUrls = "";
  private es.construk.authserver.data.internal.AccessTokenFormat accessTokenFormat =
      es.construk.authserver.data.internal.AccessTokenFormat.OPAQUE;
  private List<String> provisioningClients = List.of();
  /** Prefijo de la audiencia de máquina (P2.15): cada aplicación usa «prefijo:CÓDIGO» (las audiencias son únicas). */
  private String machineAudience = "auth-server-machine";
  /**
   * Prefijo de la audiencia de la API de cuenta (P2.27): cada aplicación usa «prefijo:CÓDIGO» para
   * que su backend gestione el perfil de la persona con el token de esa persona.
   */
  private String accountAudience = "auth-server-account";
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
    if (machineAudience == null || machineAudience.isBlank() || machineAudience.equals(adminAudience))
      throw new IllegalArgumentException("oidc.machine-audience is required and differs from admin");
    if (adminAudience == null || adminAudience.isBlank())
      throw new IllegalArgumentException("oidc.admin-audience is required");
    if (accountAudience == null
        || accountAudience.isBlank()
        || accountAudience.equals(adminAudience)
        || accountAudience.equals(machineAudience))
      throw new IllegalArgumentException(
          "oidc.account-audience is required and differs from admin and machine");
    var metadataUrls = clientIdMetadataDocumentUrlSet();
    for (String url : metadataUrls) {
      if (!es.construk.authserver.util.OAuthClientIdMetadataUrls.isValid(url))
        throw new IllegalArgumentException(
            "oidc.client-id-metadata-document-urls must contain exact HTTPS URLs with a path");
    }
    if (metadataUrls.size() != parsedClientIdMetadataDocumentUrls().size())
      throw new IllegalArgumentException("oidc.client-id-metadata-document-urls contains duplicates");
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

  public java.util.Set<String> clientIdMetadataDocumentUrlSet() {
    return java.util.Set.copyOf(parsedClientIdMetadataDocumentUrls());
  }

  private java.util.List<String> parsedClientIdMetadataDocumentUrls() {
    if (clientIdMetadataDocumentUrls == null || clientIdMetadataDocumentUrls.isBlank())
      return java.util.List.of();
    return java.util.Arrays.stream(clientIdMetadataDocumentUrls.split(",", -1))
        .map(String::trim)
        .toList();
  }
}
