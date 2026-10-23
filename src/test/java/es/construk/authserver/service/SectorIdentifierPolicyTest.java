package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

class SectorIdentifierPolicyTest {
  private final SectorIdentifierDocumentFetcher documents =
      mock(SectorIdentifierDocumentFetcher.class);
  private final SectorIdentifierPolicy policy = new SectorIdentifierPolicy(documents);

  @Test
  void usesTheSingleRedirectHostAndNormalizesDnsNames() {
    Client client = client("https://EXAMPLE.test/callback");
    assertEquals("example.test", policy.validateAndResolve(client));
    assertEquals("example.test", policy.sectorIdentifier(client));
    verifyNoInteractions(documents);
  }

  @Test
  void requiresSectorDocumentForMultipleHostsAndValidatesEveryRedirectExactly() {
    Client client = client("https://one.example/callback", "https://two.example/callback");
    assertThrows(IllegalArgumentException.class, () -> policy.validateAndResolve(client));
    client.setSectorIdentifierUri("https://sector.example/sector.json");
    when(documents.fetch(URI.create(client.getSectorIdentifierUri())))
        .thenReturn(List.of("https://one.example/callback", "https://two.example/callback"));

    assertEquals("sector.example", policy.validateAndResolve(client));
    when(documents.fetch(URI.create(client.getSectorIdentifierUri())))
        .thenReturn(List.of("https://one.example/callback"));
    assertThrows(IllegalArgumentException.class, () -> policy.validateAndResolve(client));
    verify(documents, times(2)).fetch(URI.create(client.getSectorIdentifierUri()));
  }

  @Test
  void rejectsEmptyRedirectsMalformedSectorUrisAndUnresolvedStoredSectors() {
    Client empty = client();
    assertThrows(IllegalArgumentException.class, () -> policy.validateAndResolve(empty));

    Client invalid = client("https://example.test/callback");
    invalid.setSectorIdentifierUri("http://sector.example/sector.json");
    assertThrows(IllegalArgumentException.class, () -> policy.validateAndResolve(invalid));

    invalid.setSectorIdentifierUri(null);
    invalid.getRedirectUris().add(redirect("https://other.example/callback"));
    assertThrows(IllegalArgumentException.class, () -> policy.sectorIdentifier(invalid));
  }

  @Test
  void fetcherRejectsInsecureAndNonPublicDestinationsBeforeConnecting() {
    SectorIdentifierDocumentFetcher fetcher = new SectorIdentifierDocumentFetcher(new tools.jackson.databind.ObjectMapper());
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.fetch(URI.create("http://sector.example/sector.json")));
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.fetch(URI.create("https://127.0.0.1/sector.json")));
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.fetch(URI.create("https://localhost/sector.json")));
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.fetch(URI.create("https://192.88.99.1/sector.json")));
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.fetch(URI.create("https://[2001:0::1]/sector.json")));
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.fetch(URI.create("https://[2002:c000:0201::1]/sector.json")));
  }

  private static Client client(String... uris) {
    Client client = new Client("test-client");
    for (String uri : uris) client.getRedirectUris().add(redirect(uri));
    return client;
  }

  private static ClientRedirectUri redirect(String value) {
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setUri(value);
    return redirect;
  }
}
