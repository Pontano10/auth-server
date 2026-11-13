package es.construk.authserver.bff;

import es.construk.authserver.security.EncryptedJsonCodec;
import es.construk.authserver.util.TokenDigests;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Shared, encrypted OAuth login transactions with atomic single-use callback consumption. */
@Component
@ConditionalOnProperty(
    name = "app.shared-state.mode", havingValue = "jdbc", matchIfMissing = true)
public class JdbcBffLoginTransactions implements BffLoginTransactions {
  private static final String VERSION = "bff-login-transaction/v1";

  private final JdbcTemplate jdbc;
  private final EncryptedJsonCodec codec;

  public JdbcBffLoginTransactions(JdbcTemplate jdbc, EncryptedJsonCodec codec) {
    this.jdbc = jdbc;
    this.codec = codec;
  }

  @Override
  @Transactional
  public String start(String sourceHash, Transaction transaction) {
    if (sourceHash == null || !sourceHash.matches("[0-9a-f]{64}"))
      throw new IllegalArgumentException("Invalid login source");
    purgeExpired();
    jdbc.queryForObject(
        "SELECT capacity_name FROM auth_bff_capacity_guard "
            + "WHERE capacity_name = 'login-transactions' FOR UPDATE",
        String.class);
    Integer sourceCount =
        jdbc.queryForObject(
            "SELECT COUNT(*) FROM auth_bff_login_transaction WHERE source_hash = ?",
            Integer.class,
            sourceHash);
    if (sourceCount == null || sourceCount >= MAX_PENDING_PER_SOURCE)
      throw new CapacityExceededException(true);
    Integer count =
        jdbc.queryForObject("SELECT COUNT(*) FROM auth_bff_login_transaction", Integer.class);
    if (count == null || count >= MAX_PENDING) throw new CapacityExceededException(false);
    String rawId = InMemoryBffSessionStore.newId();
    String hash = TokenDigests.digest(rawId);
    Instant expiresAt = transaction.startedAt().plus(LIFETIME);
    jdbc.update(
        "INSERT INTO auth_bff_login_transaction "
            + "(transaction_hash, payload, payload_version, started_at, expires_at, source_hash) "
            + "VALUES (?, ?, 1, ?, ?, ?)",
        hash,
        encode(transaction, hash),
        Timestamp.from(transaction.startedAt()),
        Timestamp.from(expiresAt),
        sourceHash);
    return rawId;
  }

  @Override
  @Transactional
  public Optional<Transaction> consume(String id) {
    if (id == null || !TokenDigests.isCredential(id) || id.length() != 43) return Optional.empty();
    String hash = TokenDigests.digest(id);
    Row row = row(hash).orElse(null);
    if (row == null) return Optional.empty();
    jdbc.update("DELETE FROM auth_bff_login_transaction WHERE transaction_hash = ?", hash);
    if (row.version() != 1) return Optional.empty();
    Transaction transaction = codec.open(row.payload(), VERSION, context(hash), Transaction.class);
    return Optional.of(transaction);
  }

  @Override
  public Instant now() {
    return jdbc.queryForObject(
        "SELECT CURRENT_TIMESTAMP", (rs, row) -> rs.getTimestamp(1).toInstant());
  }

  @Override
  @Scheduled(initialDelay = 60_000, fixedDelay = 60_000)
  @Transactional
  public void purgeExpired() {
    jdbc.update(
        "DELETE FROM auth_bff_login_transaction WHERE expires_at <= CURRENT_TIMESTAMP");
  }

  private Optional<Row> row(String hash) {
    try {
      return Optional.ofNullable(
          jdbc.queryForObject(
              "SELECT payload, payload_version FROM auth_bff_login_transaction "
                  + "WHERE transaction_hash = ? AND expires_at > CURRENT_TIMESTAMP FOR UPDATE",
              JdbcBffLoginTransactions::map,
              hash));
    } catch (EmptyResultDataAccessException ex) {
      jdbc.update(
          "DELETE FROM auth_bff_login_transaction WHERE transaction_hash = ? "
              + "AND expires_at <= CURRENT_TIMESTAMP",
          hash);
      return Optional.empty();
    }
  }

  private static Row map(ResultSet rs, int row) throws SQLException {
    return new Row(rs.getString("payload"), rs.getInt("payload_version"));
  }

  private String encode(Transaction transaction, String hash) {
    return codec.seal(transaction, VERSION, context(hash));
  }

  private static String context(String hash) {
    return "auth-server:bff-login-transaction:v1:" + hash;
  }

  private record Row(String payload, int version) {}
}
