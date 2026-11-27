package es.construk.authserver.data.response;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class SessionSecurityResponseTest {
  @Test
  void snapshotsAndProtectsImprovementAndWarningLists() {
    var sourceImprovements = new ArrayList<>(List.of("reduce maximum lifetime"));
    var sourceWarnings = new ArrayList<>(List.of("client exceeds application policy"));
    var response = response(sourceImprovements, sourceWarnings);

    sourceImprovements.clear();
    sourceWarnings.add("another warning");

    assertEquals(List.of("reduce maximum lifetime"), response.improvements());
    assertEquals(List.of("client exceeds application policy"), response.warnings());
    assertThrows(UnsupportedOperationException.class, () -> response.improvements().clear());
    assertThrows(UnsupportedOperationException.class, () -> response.warnings().clear());
  }

  @Test
  void preservesNullCollectionComponents() {
    var response = response(null, null);

    assertNull(response.improvements());
    assertNull(response.warnings());
  }

  private static SessionSecurityResponse response(List<String> improvements, List<String> warnings) {
    return new SessionSecurityResponse(
        "GLOBAL", null, null, 43_200, "GLOBAL", 43_200, 900, "GLOBAL", "L3", null, improvements, warnings,
        null, null, null, 0, "DEFAULT", 43_200, 0, "DEFAULT", 900, 300, "DEFAULT", 300, "HIGH_SECURITY",
        null, false, false);
  }
}
