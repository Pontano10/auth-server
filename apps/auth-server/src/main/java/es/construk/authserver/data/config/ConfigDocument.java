package es.construk.authserver.data.config;

import es.construk.authserver.data.RecordCopies;
import java.time.Instant;
import java.util.List;

/**
 * Portable copy of the configuration of one or more apps (apps, roles, audiences, endpoint
 * policies and clients). It never carries secrets, users, keys or tokens.
 */
public record ConfigDocument(Integer formato, Instant generadoEn, List<AppConfig> apps) {
  public static final int FORMATO = 1;

  public ConfigDocument {
    apps = RecordCopies.immutableList(apps);
  }

  public record AppConfig(
      String code,
      String name,
      String description,
      String accessTokenFormat,
      List<String> roles,
      List<AudienceConfig> audiences,
      List<ClientConfig> clients) {
    public AppConfig {
      roles = RecordCopies.immutableList(roles);
      audiences = RecordCopies.immutableList(audiences);
      clients = RecordCopies.immutableList(clients);
    }
  }

  public record AudienceConfig(String aud, String description, List<EndpointConfig> endpoints) {
    public AudienceConfig {
      endpoints = RecordCopies.immutableList(endpoints);
    }
  }

  public record EndpointConfig(
      String httpMethod,
      String pathPattern,
      String description,
      boolean enabled,
      List<String> roles) {
    public EndpointConfig {
      roles = RecordCopies.immutableList(roles);
    }
  }

  public record ClientConfig(
      String clientId,
      boolean confidential,
      boolean requirePkce,
      long accessTokenTtl,
      long idTokenTtl,
      long refreshTokenTtl,
      boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes,
      String accessTokenFormat,
      String backchannelLogoutUri,
      boolean backchannelLogoutSessionRequired,
      String tokenEndpointAuthMethod,
      String tokenEndpointAuthSigningAlg,
      String clientJwks,
      String subjectType,
      String sectorIdentifierUri,
      String idTokenSignedResponseAlg,
      List<String> allowedClaims,
      List<String> audiences) {
    public ClientConfig {
      redirectUris = RecordCopies.immutableList(redirectUris);
      postLogoutRedirectUris = RecordCopies.immutableList(postLogoutRedirectUris);
      scopes = RecordCopies.immutableList(scopes);
      grantTypes = RecordCopies.immutableList(grantTypes);
      allowedClaims = RecordCopies.immutableList(allowedClaims);
      audiences = RecordCopies.immutableList(audiences);
    }
  }
}
