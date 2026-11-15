package es.construk.authserver.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HexFormat;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Records a verified logout event in the same transaction as its revocation. */
@Component
@RequiredArgsConstructor
public class FederatedLogoutReplayStore {
  private final JdbcTemplate jdbc;

  @Transactional(propagation = Propagation.MANDATORY)
  public boolean record(String provider, String issuer, String client, String jti, Instant expiresAt) {
    String id = digest(part(provider) + part(issuer) + part(client) + part(jti));
    return jdbc.update(
        "INSERT INTO oidc_federated_logout_replay (id, expires_at) VALUES (?, ?)"
            + " ON CONFLICT DO NOTHING",
        id, Timestamp.from(expiresAt)) == 1;
  }

  private static String part(String value) {
    return value.length() + ":" + value;
  }

  private static String digest(String value) {
    try {
      return HexFormat.of().formatHex(
          MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException("SHA-256 is unavailable", ex);
    }
  }
}
