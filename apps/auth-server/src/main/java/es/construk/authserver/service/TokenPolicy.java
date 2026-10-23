package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.jpa.entity.Client;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class TokenPolicy {
  private final OidcProperties properties;

  public AccessTokenFormat format(Client client) {
    return format(client, properties.getAccessTokenFormat());
  }

  /** Local JWT validation cannot observe revocation before this bounded lifetime ends. */
  public long lifetimeSeconds(Client client, AccessTokenFormat format) {
    long requested = client.getAccessTokenTtl();
    if (requested < 1 || requested > 86_400)
      throw new IllegalStateException("Client access token lifetime must be between 1 and 86400");
    if (format == AccessTokenFormat.OPAQUE) return requested;
    if (format != AccessTokenFormat.JWT)
      throw new IllegalStateException("Access token format must resolve to OPAQUE or JWT");
    return Math.min(requested, properties.getJwtAccessTokenMaxLifetimeSeconds());
  }

  public static AccessTokenFormat format(Client client, AccessTokenFormat global) {
    if (client.getAccessTokenFormat() != null
        && client.getAccessTokenFormat() != AccessTokenFormat.INHERIT)
      return client.getAccessTokenFormat();
    if (client.getApp() != null
        && client.getApp().getAccessTokenFormat() != null
        && client.getApp().getAccessTokenFormat() != AccessTokenFormat.INHERIT)
      return client.getApp().getAccessTokenFormat();
    if (global == null || global == AccessTokenFormat.INHERIT)
      throw new IllegalStateException("Global access token format must be OPAQUE or JWT");
    return global;
  }
}
