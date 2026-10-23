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
public record VerifiedBearer(
    String subject,
    String clientId,
    List<String> audiences,
    Set<String> scopes,
    Instant expiresAt,
    Map<String, Object> claims) {

  public VerifiedBearer {
    audiences = audiences == null ? List.of() : List.copyOf(audiences);
    scopes = scopes == null ? Set.of() : Set.copyOf(scopes);
    claims = claims == null ? Map.of() : Map.copyOf(claims);
  }
}
