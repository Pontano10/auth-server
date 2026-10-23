package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import org.junit.jupiter.api.Test;

class TokenPolicyTest {
  @Test
  void jwtLifetimeIsBoundedWithoutExtendingShorterClientsOrChangingOpaqueLifetime() {
    var properties = new OidcProperties();
    var policy = new TokenPolicy(properties);
    var client = new Client("c");
    client.setAccessTokenTtl(900);
    assertEquals(900, policy.lifetimeSeconds(client, AccessTokenFormat.OPAQUE));
    assertEquals(300, policy.lifetimeSeconds(client, AccessTokenFormat.JWT));
    properties.setJwtAccessTokenMaxLifetimeSeconds(60);
    assertEquals(60, policy.lifetimeSeconds(client, AccessTokenFormat.JWT));
    client.setAccessTokenTtl(1);
    assertEquals(1, policy.lifetimeSeconds(client, AccessTokenFormat.JWT));
    client.setAccessTokenTtl(86_400);
    assertEquals(86_400, policy.lifetimeSeconds(client, AccessTokenFormat.OPAQUE));
    assertThrows(
        IllegalStateException.class,
        () -> policy.lifetimeSeconds(client, AccessTokenFormat.INHERIT));
    assertThrows(IllegalStateException.class, () -> policy.lifetimeSeconds(client, null));
    for (long ttl : new long[] {0, -1, 86_401, Long.MAX_VALUE}) {
      client.setAccessTokenTtl(ttl);
      assertThrows(
          IllegalStateException.class, () -> policy.lifetimeSeconds(client, AccessTokenFormat.JWT));
    }
  }

  @Test
  void unresolvedGlobalFormatFailsClosed() {
    var client = new Client("c");
    assertThrows(IllegalStateException.class, () -> TokenPolicy.format(client, null));
    assertThrows(
        IllegalStateException.class, () -> TokenPolicy.format(client, AccessTokenFormat.INHERIT));
  }

  @Test
  void tokenFormatIsInheritedAndClientOverridesApplicationAndGlobal() {
    var properties = new OidcProperties();
    var policy = new TokenPolicy(properties);
    var client = new Client("c");
    var app = new App();
    client.setApp(app);
    assertEquals(AccessTokenFormat.OPAQUE, policy.format(client));
    properties.setAccessTokenFormat(AccessTokenFormat.JWT);
    assertEquals(AccessTokenFormat.JWT, policy.format(client));
    app.setAccessTokenFormat(AccessTokenFormat.OPAQUE);
    assertEquals(AccessTokenFormat.OPAQUE, policy.format(client));
    client.setAccessTokenFormat(AccessTokenFormat.JWT);
    assertEquals(AccessTokenFormat.JWT, policy.format(client));
    client.setAccessTokenFormat(null);
    app.setAccessTokenFormat(null);
    client.setApp(null);
    assertEquals(AccessTokenFormat.JWT, policy.format(client));
  }
}
