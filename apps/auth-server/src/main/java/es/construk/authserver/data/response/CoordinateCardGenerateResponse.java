package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.time.Instant;
import java.util.Map;

public record CoordinateCardGenerateResponse(
    String userId,
    int version,
    int rows,
    int cols,
    String rowLabels,
    int colStart,
    int valueLength,
    Map<String, String> cells,
    boolean sessionsRevoked,
    Instant generatedAt) {
  public CoordinateCardGenerateResponse {
    cells = RecordCopies.immutableMap(cells);
  }

  @Override
  public String toString() {
    return "CoordinateCard[redacted]";
  }
}
