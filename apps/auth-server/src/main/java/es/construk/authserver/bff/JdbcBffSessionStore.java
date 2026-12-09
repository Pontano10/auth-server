package es.construk.authserver.bff;

import es.construk.authserver.security.EncryptedJsonCodec;
import es.construk.authserver.util.TokenDigests;
import es.construk.authserver.web.SharedStateKeyHasher;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.function.UnaryOperator;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** PostgreSQL-backed shared BFF sessions. Every token-bearing payload is encrypted at rest. */
@Component
@ConditionalOnProperty(
    name = "app.shared-state.mode", havingValue = "jdbc", matchIfMissing = true)
public class JdbcBffSessionStore implements BffSessionStore {
  static final int MAX_SESSIONS = 10_000;
  private static final String VERSION = "bff-session/v1";

  private final JdbcTemplate jdbc;
  private final EncryptedJsonCodec codec;
  private final SharedStateKeyHasher keyHasher;
  private final Duration idleTimeout;

  @Autowired
  public JdbcBffSessionStore(
      JdbcTemplate jdbc,
      EncryptedJsonCodec codec,
      SharedStateKeyHasher keyHasher,
      BffPortalAdminProperties properties) {
    this.jdbc = jdbc;
    this.codec = codec;
    this.keyHasher = keyHasher;
    this.idleTimeout = Duration.ofSeconds(properties.getIdleTimeoutSeconds());
  }

  @Override
  @Transactional
  public String create(BffSession session) {
    purgeExpired();
    jdbc.queryForObject(
        "SELECT capacity_name FROM auth_bff_capacity_guard WHERE capacity_name = 'sessions' FOR UPDATE",
        String.class);
    // P1.5: one account keeps at most MAX_SESSIONS_PER_SUBJECT sessions; the oldest end first.
    jdbc.update(
        "DELETE FROM auth_bff_session WHERE session_hash IN (SELECT session_hash FROM auth_bff_session "
            + "WHERE sub_hash = ? ORDER BY created_at DESC, session_hash OFFSET ?)",
        keyHasher.bffSubject(session.sub()),
        MAX_SESSIONS_PER_SUBJECT - 1);
    Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM auth_bff_session", Integer.class);
    if (count != null && count >= MAX_SESSIONS)
      throw new IllegalStateException("Too many BFF sessions");
    String rawId = InMemoryBffSessionStore.newId();
    String hash = TokenDigests.digest(rawId);
    jdbc.update(
        "INSERT INTO auth_bff_session "
            + "(session_hash, payload, payload_version, created_at, last_seen_at, expires_at, sid_hash, sub_hash, idle_expires_at) "
            + "VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)",
        hash,
        encode(session, hash),
        Timestamp.from(session.createdAt()),
        Timestamp.from(session.lastSeenAt()),
        Timestamp.from(session.expiresAt()),
        keyHasher.bffSessionId(session.sid()),
        keyHasher.bffSubject(session.sub()),
        Timestamp.from(session.idleExpiresAt(idleTimeout)));
    return rawId;
  }

  @Override
  @Transactional
  public Optional<BffSession> find(String rawId) {
    if (!wellFormed(rawId)) return Optional.empty();
    String hash = TokenDigests.digest(rawId);
    Row row = row(hash).orElse(null);
    if (row == null) return Optional.empty();
    Instant now = databaseNow();
    BffSession session = decode(row, hash);
    if (!live(session, now)) {
      jdbc.update("DELETE FROM auth_bff_session WHERE session_hash = ?", hash);
      return Optional.empty();
    }
    BffSession touched = session.touch(now);
    jdbc.update(
        "UPDATE auth_bff_session SET payload = ?, last_seen_at = ?, idle_expires_at = ? WHERE session_hash = ?",
        encode(touched, hash), Timestamp.from(now), Timestamp.from(touched.idleExpiresAt(idleTimeout)), hash);
    return Optional.of(touched);
  }

  @Override
  @Transactional
  public Optional<String> rotate(String rawId) {
    if (!wellFormed(rawId)) return Optional.empty();
    String oldHash = TokenDigests.digest(rawId);
    Row row = row(oldHash).orElse(null);
    if (row == null) return Optional.empty();
    Instant now = databaseNow();
    BffSession session = decode(row, oldHash);
    if (!live(session, now)) {
      jdbc.update("DELETE FROM auth_bff_session WHERE session_hash = ?", oldHash);
      return Optional.empty();
    }
    String newRawId = InMemoryBffSessionStore.newId();
    String newHash = TokenDigests.digest(newRawId);
    BffSession touched = session.touch(now);
    int changed =
        jdbc.update(
            "UPDATE auth_bff_session SET session_hash = ?, payload = ?, last_seen_at = ?, idle_expires_at = ? "
                + "WHERE session_hash = ?",
            newHash,
            encode(touched, newHash),
            Timestamp.from(now),
            Timestamp.from(touched.idleExpiresAt(idleTimeout)),
            oldHash);
    return changed == 1 ? Optional.of(newRawId) : Optional.empty();
  }

  @Override
  @Transactional
  public Optional<BffSession> update(String rawId, UnaryOperator<BffSession> change) {
    if (!wellFormed(rawId)) return Optional.empty();
    String hash = TokenDigests.digest(rawId);
    Row row = row(hash).orElse(null);
    if (row == null) return Optional.empty();
    BffSession session = decode(row, hash);
    if (!live(session, databaseNow())) {
      jdbc.update("DELETE FROM auth_bff_session WHERE session_hash = ?", hash);
      return Optional.empty();
    }
    BffSession changed = java.util.Objects.requireNonNull(change.apply(session));
    jdbc.update(
        "UPDATE auth_bff_session SET payload = ?, sid_hash = ?, sub_hash = ?, idle_expires_at = ? WHERE session_hash = ?",
        encode(changed, hash),
        keyHasher.bffSessionId(changed.sid()),
        keyHasher.bffSubject(changed.sub()),
        Timestamp.from(changed.idleExpiresAt(idleTimeout)),
        hash);
    return Optional.of(changed);
  }

  @Override
  @Transactional
  public void delete(String rawId) {
    if (wellFormed(rawId))
      jdbc.update("DELETE FROM auth_bff_session WHERE session_hash = ?", TokenDigests.digest(rawId));
  }

  @Override
  @Transactional
  public int deleteBySid(String sid) {
    return sid == null
        ? 0
        : jdbc.update(
            "DELETE FROM auth_bff_session WHERE sid_hash = ?", keyHasher.bffSessionId(sid));
  }

  @Override
  @Transactional
  public int deleteBySub(String sub) {
    return sub == null
        ? 0
        : jdbc.update(
            "DELETE FROM auth_bff_session WHERE sub_hash = ?", keyHasher.bffSubject(sub));
  }

  @Scheduled(initialDelay = 60_000, fixedDelay = 60_000)
  @Transactional
  public void purgeExpired() {
    Timestamp now = Timestamp.from(databaseNow());
    Timestamp idleCutoff = Timestamp.from(now.toInstant().minus(idleTimeout));
    jdbc.update(
        "DELETE FROM auth_bff_session WHERE expires_at <= ? OR idle_expires_at <= ? "
            + "OR (idle_expires_at IS NULL AND last_seen_at <= ?)",
        now,
        now,
        idleCutoff);
  }

  private Instant databaseNow() {
    Timestamp now = jdbc.queryForObject("SELECT CURRENT_TIMESTAMP", Timestamp.class);
    if (now == null) throw new IllegalStateException("Database clock is unavailable");
    return now.toInstant();
  }

  private Optional<Row> row(String hash) {
    try {
      return Optional.ofNullable(
          jdbc.queryForObject(
              "SELECT payload, payload_version FROM auth_bff_session WHERE session_hash = ? FOR UPDATE",
              JdbcBffSessionStore::map,
              hash));
    } catch (EmptyResultDataAccessException ex) {
      return Optional.empty();
    }
  }

  private static Row map(ResultSet rs, int row) throws SQLException {
    return new Row(rs.getString("payload"), rs.getInt("payload_version"));
  }

  private String encode(BffSession session, String hash) {
    return codec.seal(session, VERSION, context(hash));
  }

  private BffSession decode(Row row, String hash) {
    if (row.version() != 1) throw new IllegalStateException("Unsupported BFF session version");
    return codec.open(row.payload(), VERSION, context(hash), BffSession.class);
  }

  private static String context(String hash) {
    return "auth-server:bff-session:v1:" + hash;
  }

  private boolean live(BffSession session, Instant now) {
    return now.isBefore(session.expiresAt()) && now.isBefore(session.idleExpiresAt(idleTimeout));
  }

  private static boolean wellFormed(String rawId) {
    return rawId != null && rawId.matches("[A-Za-z0-9_-]{43}");
  }

  private record Row(String payload, int version) {}
}
