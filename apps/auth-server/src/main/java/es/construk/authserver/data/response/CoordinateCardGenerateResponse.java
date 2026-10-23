package es.construk.authserver.data.response;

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
  @Override
  public String toString() {
    return "CoordinateCard[redacted]";
  }
}
