package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class ClientIdMetadataDocumentServiceTest {
  private static final String CLIENT_ID = "https://gateway.example/oauth/mcp-client.json";
  private static final String CALLBACK = "https://gateway.example/oauth/mcp/callback";

  @Test
  void validatesOnlyAnAllowlistedPreRegisteredPublicPkceClientAndCachesItsDocument() {
    OidcProperties properties = properties();
    AtomicInteger fetches = new AtomicInteger();
    ClientIdMetadataDocumentFetcher fetcher = mock(ClientIdMetadataDocumentFetcher.class);
    when(fetcher.fetch(URI.create(CLIENT_ID)))
        .thenAnswer(
            ignored -> {
              fetches.incrementAndGet();
              return JsonMapper.builder()
                  .build()
                  .readTree(metadata(CLIENT_ID, CALLBACK));
            });
    var service =
        new ClientIdMetadataDocumentService(
            properties,
            fetcher,
            Clock.fixed(Instant.parse("2026-10-29T00:00:00Z"), ZoneOffset.UTC));

    Client client = registeredClient(CLIENT_ID, CALLBACK);
    service.validate(client, CALLBACK);
    service.validate(client, CALLBACK);

    assertEquals(1, fetches.get());
  }

  @Test
  void rejectsDocumentIdentityRedirectAndClientPolicyMismatches() {
    assertInvalid(metadata("https://other.example/client.json", CALLBACK), registeredClient(CLIENT_ID, CALLBACK));
    assertInvalid(metadata(CLIENT_ID, "https://attacker.example/callback"), registeredClient(CLIENT_ID, CALLBACK));

    Client client = registeredClient(CLIENT_ID, CALLBACK);
    client.setConfidential(true);
    assertInvalid(metadata(CLIENT_ID, CALLBACK), client);

    client = registeredClient(CLIENT_ID, CALLBACK);
    client.setRequirePkce(false);
    assertInvalid(metadata(CLIENT_ID, CALLBACK), client);

    client = registeredClient(CLIENT_ID, CALLBACK);
    client.getAllowedGrantTypes().getFirst().setGrantType("client_credentials");
    assertInvalid(metadata(CLIENT_ID, CALLBACK), client);
  }

  @Test
  void doesNotFetchUnconfiguredStaticClientIds() {
    var properties = new OidcProperties();
    var fetcher = mock(ClientIdMetadataDocumentFetcher.class);
    var service = new ClientIdMetadataDocumentService(properties, fetcher, Clock.systemUTC());

    assertDoesNotThrow(() -> service.validate(registeredClient(CLIENT_ID, CALLBACK), CALLBACK));
    verifyNoInteractions(fetcher);
  }

  private static void assertInvalid(String json, Client client) {
    var fetcher = mock(ClientIdMetadataDocumentFetcher.class);
    when(fetcher.fetch(URI.create(CLIENT_ID)))
        .thenReturn(JsonMapper.builder().build().readTree(json));
    var service =
        new ClientIdMetadataDocumentService(
            properties(), fetcher, Clock.systemUTC());

    assertThrows(OAuthJsonException.class, () -> service.validate(client, CALLBACK));
  }

  private static OidcProperties properties() {
    var properties = new OidcProperties();
    properties.setClientIdMetadataDocumentUrls(List.of(CLIENT_ID));
    return properties;
  }

  private static Client registeredClient(String clientId, String callback) {
    var client = new Client(clientId);
    client.setRedirectUris(List.of(redirect(callback)));
    client.setAllowedGrantTypes(List.of(grant("authorization_code"), grant("refresh_token")));
    client.setConfidential(false);
    client.setRequirePkce(true);
    client.setTokenEndpointAuthMethod("none");
    return client;
  }

  private static ClientRedirectUri redirect(String uri) {
    var redirect = new ClientRedirectUri();
    redirect.setUri(uri);
    return redirect;
  }

  private static ClientGrantType grant(String value) {
    var grant = new ClientGrantType();
    grant.setGrantType(value);
    return grant;
  }

  private static String metadata(String clientId, String callback) {
    return """
        {"client_id":"%s","client_name":"OpenClaw MCP","redirect_uris":["%s"],
         "grant_types":["authorization_code","refresh_token"],"response_types":["code"],
         "token_endpoint_auth_method":"none"}
        """.formatted(clientId, callback);
  }
}
