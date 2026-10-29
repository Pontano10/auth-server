package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ClientIdMetadataDocumentFetcherTest {
  private final ClientIdMetadataDocumentFetcher fetcher = new ClientIdMetadataDocumentFetcher();

  @Test
  void parsesJsonObjectsAndRejectsDuplicateProperties() throws Exception {
    var parsed =
        fetcher.parseDocument(
            "application/json",
            null,
            -1,
            stream("{\"client_id\":\"https://client.example/id.json\"}"));
    assertEquals("https://client.example/id.json", parsed.get("client_id").stringValue());

    assertThrows(
        Exception.class,
        () ->
            fetcher.parseDocument(
                "application/json",
                null,
                -1,
                stream("{\"client_id\":\"first\",\"client_id\":\"second\"}")));
  }

  @Test
  void rejectsUnexpectedStatusContentEncodingAndOversizedDocuments() {
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.parseResponse(302, null, null, null));
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.parseResponse(200, null, null, null));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            fetcher.parseDocument(
                "application/json",
                "gzip",
                1,
                stream("{}")));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            fetcher.parseDocument(
                "application/json",
                null,
                16 * 1024 + 1,
                stream("{}")));
    assertThrows(
        IllegalArgumentException.class,
        () -> fetcher.parseDocument("text/html", null, 2, stream("{}")));
  }

  private static ByteArrayInputStream stream(String value) {
    return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
  }
}
