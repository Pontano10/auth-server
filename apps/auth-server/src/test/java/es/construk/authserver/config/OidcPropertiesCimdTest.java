package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class OidcPropertiesCimdTest {
  @Test
  void emptyListKeepsClientMetadataDocumentsDisabled() {
    var properties = properties();

    properties.validate();

    assertFalse(properties.supportsClientIdMetadataDocuments());
  }

  @Test
  void exactHttpsUrlsEnableClientMetadataDocuments() {
    var properties = properties();
    properties.setClientIdMetadataDocumentUrls(
        List.of("https://gateway.example/oauth/mcp-client.json"));

    properties.validate();

    assertTrue(properties.supportsClientIdMetadataDocuments());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "http://gateway.example/client.json",
        "https://user@gateway.example/client.json",
        "https://gateway.example/client.json?next=/callback",
        "https://gateway.example/client.json#fragment",
        "https://gateway.example"
      })
  void rejectsUrlsThatCouldChangeOrHideTheFetchedResource(String value) {
    var properties = properties();
    properties.setClientIdMetadataDocumentUrls(List.of(value));

    assertThrows(IllegalArgumentException.class, properties::validate);
  }

  @Test
  void rejectsDuplicateAndExcessiveMetadataUrlLists() {
    var duplicate = properties();
    duplicate.setClientIdMetadataDocumentUrls(
        List.of("https://gateway.example/client.json", "https://gateway.example/client.json"));
    assertThrows(IllegalArgumentException.class, duplicate::validate);

    var excessive = properties();
    excessive.setClientIdMetadataDocumentUrls(
        java.util.stream.IntStream.range(0, 17)
            .mapToObj(index -> "https://gateway.example/client-%d.json".formatted(index))
            .toList());
    assertThrows(IllegalArgumentException.class, excessive::validate);
  }

  private static OidcProperties properties() {
    var properties = new OidcProperties();
    properties.setIssuer("https://issuer.example/auth");
    return properties;
  }
}
