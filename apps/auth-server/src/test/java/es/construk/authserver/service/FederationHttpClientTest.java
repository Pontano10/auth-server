package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class FederationHttpClientTest {
  final FederationHttpClient client = new FederationHttpClient(JsonMapper.builder().build());

  static ByteArrayInputStream body(String text) {
    return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void readsOnlyASmallPlainJsonObject() throws Exception {
    assertEquals(
        Map.of("a", "b"), client.parse(200, "application/json; charset=utf-8", null, 9, body("{\"a\":\"b\"}")));
    for (Object[] bad :
        new Object[][] {
          {500, "application/json", null, 2L, "{}"},
          {200, "text/html", null, 2L, "{}"},
          {200, null, null, 2L, "{}"},
          {200, "application/json", "gzip", 2L, "{}"},
          {200, "application/json", null, 10_000_000L, "{}"},
          {200, "application/json", null, 2L, null},
        })
      assertThrows(
          IllegalArgumentException.class,
          () ->
              client.parse(
                  (int) bad[0],
                  (String) bad[1],
                  (String) bad[2],
                  (long) bad[3],
                  bad[4] == null ? null : body((String) bad[4])));
    String large = "{\"a\":\"" + "x".repeat(200_000) + "\"}";
    assertThrows(
        IllegalArgumentException.class, () -> client.parse(200, "application/json", null, -1, body(large)));
  }

  @Test
  void refusesNonHttpsAndPrivateDestinationsBeforeConnecting() {
    assertThrows(IllegalArgumentException.class, () -> client.getJson(URI.create("http://idp.example.org/x")));
    assertThrows(IllegalArgumentException.class, () -> client.getJson(URI.create("https://127.0.0.1/x")));
    assertThrows(
        IllegalArgumentException.class,
        () -> client.postForm(URI.create("https://10.0.0.5/token"), Map.of("a", "b"), "id", "secret"));
  }
}
