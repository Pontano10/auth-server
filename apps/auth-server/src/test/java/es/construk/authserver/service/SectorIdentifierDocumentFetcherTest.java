package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.message.BasicHeader;
import tools.jackson.databind.ObjectMapper;

class SectorIdentifierDocumentFetcherTest {
  private static final String JSON = "application/json";
  private final SectorIdentifierDocumentFetcher fetcher =
      new SectorIdentifierDocumentFetcher(new ObjectMapper());

  @Test
  void parsesBoundedJsonSectorDocuments() throws Exception {
    assertEquals(
        List.of("https://client.example/callback"),
        fetch(200, " Application/Json; charset=utf-8 ", null, -1, "[\"https://client.example/callback\"]"));
  }

  @Test
  void rejectsInvalidStatusHeadersLengthsAndMissingBody() {
    assertInvalid(204, JSON, null, 2, "[]");
    assertInvalid(200, null, null, 2, "[]");
    assertInvalid(200, "text/plain", null, 2, "[]");
    assertInvalid(200, JSON, "gzip", 2, "[]");
    assertInvalid(200, JSON, null, 16_385, "[]");
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.parseDocument(200, JSON, null, -1, null));
  }

  @Test
  void rejectsOversizedMalformedEmptyAndInvalidJsonValues() {
    assertInvalid(200, JSON, null, -1, " ".repeat(16_385));
    assertInvalid(200, JSON, null, -1, "not-json");
    assertInvalid(200, JSON, null, -1, "null");
    assertInvalid(200, JSON, null, -1, "[]");
    assertInvalid(200, JSON, null, -1, "[null]");
    assertInvalid(200, JSON, null, -1, "[\"" + "x".repeat(513) + "\"]");
    String tooManyValues =
        "[" + String.join(",", java.util.Collections.nCopies(129, "\"https://x.example\"")) + "]";
    assertInvalid(200, JSON, null, -1, tooManyValues);
  }

  @Test
  void acceptsPublicAddressesAndRejectsReservedIpv4AndIpv6Ranges() throws Exception {
    assertTrue(isPublic("8.8.8.8"));
    assertTrue(isPublic("2001:4860:4860::8888"));
    assertFalse(SectorIdentifierDocumentFetcher.isPublic(null));

    for (String address :
        List.of(
            "0.1.2.3",
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "2001::1",
            "2001:1::1",
            "2001:0:ffff::1",
            "2001:db8::1",
            "3fff:0fff::1",
            "2001:2::1",
            "2001:100::1",
            "2001:1ff::1",
            "2002:c000:0201::1",
            "3fff::1")) {
      assertFalse(isPublic(address), address);
    }

    for (String address :
        List.of(
            "100.63.0.1",
            "100.128.0.1",
            "169.253.1.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "192.1.0.1",
            "192.167.1.1",
            "192.88.98.1",
            "198.17.0.1",
            "198.20.0.1",
            "198.51.99.1",
            "198.51.101.1",
            "203.0.112.1",
            "203.1.0.1",
            "2001:200::1",
            "2001:db7::1",
            "2001:db9::1",
            "3ffe::1",
            "3fff:1000::1")) {
      assertTrue(isPublic(address), address);
    }
  }

  @Test
  void validatesUrisBeforeResolvingAndPinsDnsToValidatedHost() throws Exception {
    assertThrows(IllegalArgumentException.class, () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(null));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(URI.create("http://8.8.8.8/")));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(URI.create("https:/path")));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(URI.create("https://user@8.8.8.8/")));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(URI.create("https://8.8.8.8/#fragment")));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(URI.create("https://8.8.8.8:0/")));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(URI.create("https://8.8.8.8:65536/")));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            SectorIdentifierDocumentFetcher.resolvePublicAddresses(
                URI.create("https://8.8.8.8/" + "x".repeat(512))));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.resolvePublicAddresses(URI.create("https://192.0.2.1/")));

    assertEquals(
        List.of(InetAddress.getByName("8.8.8.8")),
        SectorIdentifierDocumentFetcher.validateResolvedAddresses(
            new InetAddress[] {InetAddress.getByName("8.8.8.8")}));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.validateResolvedAddresses(null));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.validateResolvedAddresses(new InetAddress[0]));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.validateResolvedAddresses(new InetAddress[17]));
    assertThrows(
        IllegalArgumentException.class,
        () -> SectorIdentifierDocumentFetcher.validateResolvedAddresses(new InetAddress[] {null}));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            SectorIdentifierDocumentFetcher.validateResolvedAddresses(
                new InetAddress[] {InetAddress.getByName("192.0.2.1")}));

    URI uri = URI.create("https://Example.test/sector.json");
    InetAddress pinnedAddress = InetAddress.getByName("8.8.8.8");
    var resolver = SectorIdentifierDocumentFetcher.pinnedDnsResolver(uri, List.of(pinnedAddress));
    assertArrayEquals(new InetAddress[] {pinnedAddress}, resolver.resolve("example.TEST"));
    assertEquals("example.TEST", resolver.resolveCanonicalHostname("example.TEST"));
    assertThrows(UnknownHostException.class, () -> resolver.resolve("attacker.example"));
    assertThrows(
        UnknownHostException.class, () -> resolver.resolveCanonicalHostname("attacker.example"));
  }

  @Test
  void convertsHttpEntityAndHeadersIntoAValidatedDocument() throws Exception {
    byte[] json = "[\"https://client.example/callback\"]".getBytes(StandardCharsets.UTF_8);
    HttpEntity entity = mock(HttpEntity.class);
    when(entity.getContentLength()).thenReturn((long) json.length);
    when(entity.getContent()).thenReturn(new ByteArrayInputStream(json));
    assertEquals(
        List.of("https://client.example/callback"),
        fetcher.parseResponse(
            200, new BasicHeader("Content-Type", JSON), null, entity));

    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.parseResponse(200, null, null, null));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            fetcher.parseResponse(
                200,
                new BasicHeader("Content-Type", JSON),
                new BasicHeader("Content-Encoding", "gzip"),
                entity));
  }

  @Test
  void preservesValidationErrorsAndWrapsTransportFailures() {
    var validation = new IllegalArgumentException("validation");
    assertSame(validation, SectorIdentifierDocumentFetcher.translateFetchFailure(validation));

    IOException transport = new IOException("transport");
    var translated = SectorIdentifierDocumentFetcher.translateFetchFailure(transport);
    assertEquals("Invalid sector_identifier_uri document", translated.getMessage());
    assertSame(transport, translated.getCause());
  }

  private List<String> fetch(
      int status, String type, String encoding, long length, String value) throws Exception {
    return fetcher.parseDocument(
        status,
        type,
        encoding,
        length,
        new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8)));
  }

  private void assertInvalid(int status, String type, String encoding, long length, String value) {
    assertThrows(
        Exception.class,
        () -> {
          fetch(status, type, encoding, length, value);
        });
  }

  private static boolean isPublic(String address) throws Exception {
    return SectorIdentifierDocumentFetcher.isPublic(InetAddress.getByName(address));
  }
}
