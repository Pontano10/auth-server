package es.construk.auth.rs;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Result of bearer validation: who presented the token and for which client and audience. It
 * carries no permissions; authorities come from endpoint policies and ownership from the
 * application.
 *
 * @param subject {@code sub}, or {@code null} for client-credentials tokens
 * @param clientId client the token was issued to
 * @param audiences {@code aud} values; always contains the configured audience
 * @param scopes granted scopes
 * @param expiresAt {@code exp}
 * @param claims remaining claims, read-only
 */
@lombok.Value
@lombok.experimental.Accessors(fluent = true)
public class VerifiedBearer {
  private final String subject;
  private final String clientId;
  private final List<String> audiences;
  private final Set<String> scopes;
  private final Instant expiresAt;
  private final Map<String, Object> claims;

  public VerifiedBearer(
      String subject,
      String clientId,
      List<String> audiences,
      Set<String> scopes,
      Instant expiresAt,
      Map<String, Object> claims) {
    audiences = audiences == null ? Compat.list() : Compat.listCopy(audiences);
    scopes = scopes == null ? Compat.set() : Compat.setCopy(scopes);
    claims = claims == null ? Compat.map() : Compat.mapCopy(claims);
    this.subject = subject;
    this.clientId = clientId;
    this.audiences = audiences;
    this.scopes = scopes;
    this.expiresAt = expiresAt;
    this.claims = claims;
  }
}
