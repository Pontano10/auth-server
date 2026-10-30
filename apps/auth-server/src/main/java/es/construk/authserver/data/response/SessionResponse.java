package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.time.Instant;
import java.util.List;

public record SessionResponse(
    String id,
    String clientId,
    String appCode,
    List<String> scopes,
    Instant createdAt,
    Instant expiresAt,
    boolean revoked,
    String tokenType,
    Instant accessExpiresAt,
    Instant refreshExpiresAt,
    boolean renewable,
    Instant lastUsedAt,
    String state,
    String opSessionId,
    String accessTokenFormat,
    boolean current) {
  public SessionResponse {
    scopes = RecordCopies.immutableList(scopes);
  }
}
