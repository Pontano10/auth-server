package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.jpa.entity.Client;
import org.junit.jupiter.api.Test;

class ClientIdMetadataDocumentPolicyTest {
  private static final String URL = "https://mcp.example.test/oauth/client.json";

  private static Client publicClient(String clientId) {
    var client = mock(Client.class);
    when(client.getClientId()).thenReturn(clientId);
    when(client.isConfidential()).thenReturn(false);
    when(client.isRequirePkce()).thenReturn(true);
    return client;
  }

  private static ClientIdMetadataDocumentPolicy policy(String urls) {
    var properties = new OidcProperties();
    properties.setClientIdMetadataDocumentUrls(urls);
    return new ClientIdMetadataDocumentPolicy(properties);
  }

  @Test
  void supportFollowsTheConfiguredAllowlist() {
    assertFalse(policy("").isSupported());
    assertTrue(policy(URL).isSupported());
  }

  @Test
  void ordinaryClientIdsAreAlwaysAccepted() {
    var policy = policy("");
    assertTrue(policy.accepts(null));
    assertTrue(policy.accepts(publicClient("web-app")));
    // A malformed URL-looking id is treated as a URL id and refused.
    assertFalse(policy.accepts(publicClient("https:not a url")));
    assertTrue(policy.accepts(publicClient("ftp://example.test/x")));
  }

  @Test
  void urlClientIdsNeedAnAllowlistedPreRegisteredPublicPkceClient() {
    var policy = policy(URL);
    assertTrue(policy.accepts(publicClient(URL)));
    assertFalse(policy("").accepts(publicClient(URL)));
    assertFalse(policy.accepts(publicClient("https://other.example.test/oauth/client.json")));
    assertFalse(policy.accepts(publicClient("http://mcp.example.test/oauth/client.json")));

    var confidential = publicClient(URL);
    when(confidential.isConfidential()).thenReturn(true);
    assertFalse(policy.accepts(confidential));

    var noPkce = publicClient(URL);
    when(noPkce.isRequirePkce()).thenReturn(false);
    assertFalse(policy.accepts(noPkce));

    var secret = publicClient(URL);
    when(secret.getClientSecretHash()).thenReturn("hash");
    assertFalse(policy.accepts(secret));

    var jwks = publicClient(URL);
    when(jwks.getClientJwks()).thenReturn("{}");
    assertFalse(policy.accepts(jwks));

    var basic = publicClient(URL);
    when(basic.getTokenEndpointAuthMethod()).thenReturn("client_secret_basic");
    assertFalse(policy.accepts(basic));

    var none = publicClient(URL);
    when(none.getTokenEndpointAuthMethod()).thenReturn("none");
    assertTrue(policy.accepts(none));
  }
}
