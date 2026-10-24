package es.construk.authserver.service;

import es.construk.authserver.exception.OAuthClientAuthException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Stores one-use client assertion IDs in the shared database across every server instance. */
@Service
@RequiredArgsConstructor
public class ClientAssertionReplayService {
  private final JdbcTemplate jdbc;

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void consume(String clientId, String jti, Instant retainUntil) {
    String id = digest(clientId.length() + ":" + clientId + jti);
    try {
      jdbc.update(
          "INSERT INTO oidc_client_assertion_replay (id, client_id, expires_at) VALUES (?, ?, ?)",
          id,
          clientId,
          java.sql.Timestamp.from(retainUntil));
    } catch (DuplicateKeyException ex) {
      throw new OAuthClientAuthException();
    }
  }

  private String digest(String value) {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException("SHA-256 is unavailable", ex);
    }
  }
}
