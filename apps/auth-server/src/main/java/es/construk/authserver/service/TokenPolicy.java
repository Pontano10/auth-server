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

  /** Session profiles; absent in narrow tests, where the client columns apply. */
  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private SessionSecurityService sessions;

  public AccessTokenFormat format(Client client) {
    return format(client, properties.getAccessTokenFormat());
  }

  /** Local JWT validation cannot observe revocation before this bounded lifetime ends. */
  public long lifetimeSeconds(Client client, AccessTokenFormat format) {
    long requested = lifetimes(client).accessSeconds();
    if (requested < 1 || requested > 86_400)
      throw new IllegalStateException("Client access token lifetime must be between 1 and 86400");
    if (format == AccessTokenFormat.OPAQUE) return requested;
    if (format != AccessTokenFormat.JWT)
      throw new IllegalStateException("Access token format must resolve to OPAQUE or JWT");
    return Math.min(requested, properties.getJwtAccessTokenMaxLifetimeSeconds());
  }

  /** Access, identity and refresh lifetimes of a client: its profile or its own columns. */
  public SessionSecurityService.TokenLifetimes lifetimes(Client client) {
    if (sessions != null) return sessions.tokenLifetimes(client);
    return new SessionSecurityService.TokenLifetimes(
        client.getAccessTokenTtl(),
        client.getIdTokenTtl(),
        client.getRefreshTokenTtl(),
        client.getRefreshTokenTtl());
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
