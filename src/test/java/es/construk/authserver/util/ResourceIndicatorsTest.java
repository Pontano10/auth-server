package es.construk.authserver.util;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.exception.OAuthJsonException;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class ResourceIndicatorsTest {
  @Test
  void acceptsAbsoluteUrisIncludingOpaqueIdentifiersAndQueries() {
    assertEquals(
        "https://api.example.test/v1?tenant=blue%2Fgreen",
        ResourceIndicators.validate("https://api.example.test/v1?tenant=blue%2Fgreen"));
    assertEquals("urn:example:api", ResourceIndicators.validate("urn:example:api"));
    String prefix = "https://api.example.test/";
    String maximumLengthUri = prefix + "a".repeat(ResourceIndicators.MAX_RESOURCE_LENGTH - prefix.length());
    assertEquals(ResourceIndicators.MAX_RESOURCE_LENGTH, maximumLengthUri.length());
    assertEquals(maximumLengthUri, ResourceIndicators.validate(maximumLengthUri));
    assertNull(ResourceIndicators.validate(null));
  }

  @Test
  void rejectsNonAbsoluteMalformedFragmentedNonAsciiAndOverlongUris() {
    for (String resource :
        new String[] {
          "",
          " ",
          "/api/v1",
          "https://api.example.test/v1#",
          "https://api.example.test/%ZZ",
          "https://api.example.test/a b",
          "https://éxample.test/api",
          "https://api.example.test/" + "a".repeat(240)
        }) {
      assertInvalidTarget(() -> ResourceIndicators.validate(resource));
    }
  }

  @Test
  void distinguishesOmissionFromAnEmptyOrRepeatedFormParameter() {
    assertNull(ResourceIndicators.single(Map.of()));
    assertEquals(
        "https://api.example.test/",
        ResourceIndicators.single(Map.of("resource", new String[] {"https://api.example.test/"})));
    assertInvalidTarget(
        () -> ResourceIndicators.single(Map.of("resource", new String[] {""})));
    OAuthJsonException repeated =
        assertThrows(
            OAuthJsonException.class,
            () ->
                ResourceIndicators.single(
                    Map.of(
                        "resource",
                        new String[] {"https://one.example/api", "https://two.example/api"})));
    assertEquals("invalid_request", repeated.getCode());
    assertEquals(
        "",
        ResourceIndicators.singleRaw(Map.of("resource", new String[] {""})),
        "Authorization parsing preserves the raw empty value until the redirect is trusted");
  }

  private static void assertInvalidTarget(Executable executable) {
    OAuthJsonException exception = assertThrows(OAuthJsonException.class, executable);
    assertEquals("invalid_target", exception.getCode());
  }
}
