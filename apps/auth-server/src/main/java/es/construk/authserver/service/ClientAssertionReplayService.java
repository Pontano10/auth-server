package es.construk.authserver.service;

import es.construk.authserver.exception.OAuthClientAuthException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import es.construk.authserver.web.IndependentWriteConnections;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Stores one-use client assertion IDs in the shared database across every server instance. */
@Service
public class ClientAssertionReplayService {
  private final IndependentWriteConnections writes;

  /**
   * The insert commits on its own, before the token transaction does, so a replay is refused on
   * every instance at once. It runs on the independent write pool when there is one (PERF-02),
   * so the caller never waits for a second main-pool connection while its transaction is open.
   */
  @Autowired
  public ClientAssertionReplayService(
      JdbcTemplate jdbc, ObjectProvider<IndependentWriteConnections> independentWrites) {
    IndependentWriteConnections available = independentWrites.getIfAvailable();
    this.writes = available != null ? available : new IndependentWriteConnections(jdbc);
  }

  public ClientAssertionReplayService(JdbcTemplate jdbc) {
    this.writes = new IndependentWriteConnections(jdbc);
  }

  public void consume(String clientId, String jti, Instant retainUntil) {
    String id = digest(clientId.length() + ":" + clientId + jti);
    try {
      writes.transactions().executeWithoutResult(status -> writes.jdbc().update(
          "INSERT INTO oidc_client_assertion_replay (id, client_id, expires_at) VALUES (?, ?, ?)",
          id,
          clientId,
          java.sql.Timestamp.from(retainUntil)));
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
