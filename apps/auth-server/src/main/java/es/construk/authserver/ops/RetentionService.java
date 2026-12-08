package es.construk.authserver.ops;

import es.construk.authserver.service.GrantLifecycleService;
import io.micrometer.core.instrument.Metrics;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * OPS-04: deletes expired identity data in small batches, each in its own transaction, so a run
 * can stop or fail at any point and the next one simply continues (every delete is idempotent).
 *
 * <p>Token families are removed one by one under {@link GrantLifecycleService#lock}, the same
 * user-then-family lock a refresh takes, and only after their absolute expiry plus a grace period:
 * until then a replayed refresh token still finds its family and is detected as reuse.
 */
@Slf4j
@Service
public class RetentionService {
  private final JdbcTemplate jdbc;
  private final TransactionTemplate tx;
  private final GrantLifecycleService grants;
  private final RetentionProperties props;
  private final Clock clock;
  private final AtomicLong lastSuccess = new AtomicLong();

  @Autowired
  public RetentionService(
      JdbcTemplate jdbc,
      PlatformTransactionManager transactions,
      GrantLifecycleService grants,
      RetentionProperties props) {
    this(jdbc, transactions, grants, props, Clock.systemUTC());
  }

  RetentionService(
      JdbcTemplate jdbc,
      PlatformTransactionManager transactions,
      GrantLifecycleService grants,
      RetentionProperties props,
      Clock clock) {
    this.jdbc = jdbc;
    this.tx = new TransactionTemplate(transactions);
    this.tx.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    this.grants = grants;
    this.props = props;
    this.clock = clock;
    Metrics.gauge("auth.retention.last.success", lastSuccess);
  }

  @Scheduled(
      initialDelayString = "${retention.initial-delay:PT10M}",
      fixedDelayString = "${retention.interval:PT15M}")
  public void scheduled() {
    if (!props.enabled()) return;
    try {
      run();
    } catch (RuntimeException ex) {
      Metrics.counter("auth.retention.failures").increment();
      log.error("Retention run failed ({})", ex.getClass().getSimpleName());
    }
  }

  /** One bounded pass over every category; returns rows deleted per table. */
  public Map<String, Integer> run() {
    Instant now = clock.instant();
    Instant sessionCutoff = now.minus(props.grace());
    Instant shortCutoff = now.minus(java.time.Duration.ofDays(1));
    Map<String, Integer> deleted = new LinkedHashMap<>();

    // Short-lived one-time artefacts: nothing refers to them after expiry.
    batched(deleted, "oidc_auth_code",
        "DELETE FROM oidc_auth_code WHERE code IN (SELECT code FROM oidc_auth_code"
            + " WHERE expires_at < ? AND family_id IS NULL ORDER BY expires_at LIMIT ?)",
        shortCutoff);
    batched(deleted, "oidc_passkey_challenge",
        "DELETE FROM oidc_passkey_challenge WHERE id IN (SELECT id FROM oidc_passkey_challenge"
            + " WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        shortCutoff);
    batched(deleted, "oidc_client_assertion_replay",
        "DELETE FROM oidc_client_assertion_replay WHERE id IN (SELECT id FROM"
            + " oidc_client_assertion_replay WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        now);
    batched(deleted, "oidc_federated_logout_replay",
        "DELETE FROM oidc_federated_logout_replay WHERE id IN (SELECT id FROM"
            + " oidc_federated_logout_replay WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        now);
    batched(deleted, "oidc_dpop_proof_replay",
        "DELETE FROM oidc_dpop_proof_replay WHERE id IN (SELECT id FROM"
            + " oidc_dpop_proof_replay WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        now);
    batched(deleted, "oidc_pushed_authorization_request",
        "DELETE FROM oidc_pushed_authorization_request WHERE id IN (SELECT id FROM"
            + " oidc_pushed_authorization_request WHERE expires_at < ?"
            + " ORDER BY expires_at LIMIT ?)",
        now);
    batched(deleted, "oidc_device_grant",
        "DELETE FROM oidc_device_grant WHERE id IN (SELECT id FROM oidc_device_grant"
            + " WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        shortCutoff);
    batched(deleted, "identity_notification",
        "DELETE FROM identity_notification WHERE id IN (SELECT id FROM identity_notification"
            + " WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        shortCutoff);
    batched(deleted, "oidc_invitation",
        "DELETE FROM oidc_invitation WHERE id IN (SELECT id FROM oidc_invitation"
            + " WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        shortCutoff);
    // Open registration (P2.13): unused requests die a day after expiry. Consumed ones keep the
    // proof of the accepted terms while the account lives; erasing the account deletes them.
    batched(deleted, "oidc_registration_request",
        "DELETE FROM oidc_registration_request WHERE id IN (SELECT id FROM"
            + " oidc_registration_request WHERE consumed_at IS NULL AND expires_at < ?"
            + " ORDER BY expires_at LIMIT ?)",
        shortCutoff);
    batched(deleted, "oidc_factor_recovery_code",
        "DELETE FROM oidc_factor_recovery_code WHERE id IN (SELECT id FROM"
            + " oidc_factor_recovery_code WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        shortCutoff);

    // Outbox: finished events only; pending ones are never touched.
    batched(deleted, "identity_outbox",
        "DELETE FROM identity_outbox WHERE id IN (SELECT id FROM identity_outbox"
            + " WHERE status = 'DELIVERED' AND completed_at < ? ORDER BY completed_at LIMIT ?)",
        now.minus(props.outboxDelivered()));
    batched(deleted, "identity_outbox",
        "DELETE FROM identity_outbox WHERE id IN (SELECT id FROM identity_outbox"
            + " WHERE status = 'DEAD' AND completed_at < ? ORDER BY completed_at LIMIT ?)",
        now.minus(props.outboxDead()));

    // Session model, leaves first: families, then grants, bindings and OP sessions.
    families(deleted, sessionCutoff);
    batched(deleted, "oidc_token",
        "DELETE FROM oidc_token WHERE id IN (SELECT id FROM oidc_token WHERE family_id IS NULL"
            + " AND expires_at < ? AND (refresh_expires_at IS NULL OR refresh_expires_at < ?)"
            + " ORDER BY expires_at LIMIT ?)",
        sessionCutoff, sessionCutoff);
    batched(
        deleted,
        "oidc_service_access_token",
        "DELETE FROM oidc_service_access_token WHERE id IN (SELECT id FROM"
            + " oidc_service_access_token WHERE expires_at < ? ORDER BY expires_at LIMIT ?)",
        sessionCutoff);
    batched(deleted, "oidc_authorization_grant",
        "DELETE FROM oidc_authorization_grant WHERE id IN (SELECT g.id FROM"
            + " oidc_authorization_grant g WHERE g.expires_at < ? AND NOT EXISTS (SELECT 1 FROM"
            + " oidc_token_family f WHERE f.grant_id = g.id) ORDER BY g.expires_at LIMIT ?)",
        sessionCutoff);
    batched(deleted, "oidc_op_client_binding",
        "DELETE FROM oidc_op_client_binding WHERE id IN (SELECT b.id FROM oidc_op_client_binding b"
            + " JOIN oidc_op_session s ON s.id = b.op_session_id WHERE s.absolute_expires_at < ?"
            + " AND NOT EXISTS (SELECT 1 FROM oidc_authorization_grant g WHERE g.binding_id = b.id)"
            + " AND NOT EXISTS (SELECT 1 FROM oidc_auth_code c WHERE c.binding_id = b.id)"
            + " ORDER BY s.absolute_expires_at LIMIT ?)",
        sessionCutoff);
    batched(deleted, "oidc_passkey_challenge",
        "DELETE FROM oidc_passkey_challenge WHERE id IN (SELECT c.id FROM oidc_passkey_challenge c"
            + " JOIN oidc_op_session s ON s.id = c.op_session_id WHERE s.absolute_expires_at < ?"
            + " ORDER BY s.absolute_expires_at LIMIT ?)",
        sessionCutoff);
    batched(deleted, "oidc_op_session",
        "DELETE FROM oidc_op_session WHERE id IN (SELECT s.id FROM oidc_op_session s"
            + " WHERE s.absolute_expires_at < ? AND NOT EXISTS (SELECT 1 FROM"
            + " oidc_op_client_binding b WHERE b.op_session_id = s.id) AND NOT EXISTS (SELECT 1"
            + " FROM oidc_passkey_challenge c WHERE c.op_session_id = s.id)"
            + " ORDER BY s.absolute_expires_at LIMIT ?)",
        sessionCutoff);

    // Records kept for a purpose, then removed.
    // AR-8: what an incident hold covers (the person, or the facts in its window, for its app or
    // for every app) is skipped until the hold is released.
    batched(deleted, "oidc_auth_login_event",
        "DELETE FROM oidc_auth_login_event WHERE id IN (SELECT e.id FROM oidc_auth_login_event e"
            + " WHERE e.created_at < ? AND " + notHeld("e.user_id", "e.created_at", "e.client_id")
            + " ORDER BY e.created_at LIMIT ?)",
        now.minus(props.loginEvents()));
    // The IP, browser text and sid of successful logins go with the events; the hashes that
    // detect a new browser stay.
    batched(deleted, "oidc_auth_success_login.ip",
        "UPDATE oidc_auth_success_login SET ip_address = NULL, user_agent = NULL, sid = NULL"
            + " WHERE id IN (SELECT s.id FROM oidc_auth_success_login s WHERE s.\"at\" < ? AND"
            + " (s.ip_address IS NOT NULL OR s.user_agent IS NOT NULL OR s.sid IS NOT NULL) AND "
            + notHeld("s.user_id", "s.\"at\"", "s.client_id")
            + " ORDER BY s.\"at\" LIMIT ?)",
        now.minus(props.loginEvents()));
    auditLog(deleted, now.minus(props.auditLog()));
    erasureTrail(deleted, now);

    deleted.forEach(
        (table, count) -> Metrics.counter("auth.retention.deleted", "table", table).increment(count));
    lastSuccess.set(now.getEpochSecond());
    return deleted;
  }

  private void families(Map<String, Integer> deleted, Instant cutoff) {
    int budget = props.batchSize() * props.maxBatchesPerRun();
    List<String> ids =
        jdbc.queryForList(
            "SELECT id FROM oidc_token_family WHERE expires_at < ? AND (refresh_expires_at IS NULL"
                + " OR refresh_expires_at < ?) ORDER BY expires_at LIMIT ?",
            String.class,
            Timestamp.from(cutoff),
            Timestamp.from(cutoff),
            budget);
    for (String id : ids) {
      Integer tokens =
          tx.execute(
              status -> {
                // Same lock order as a refresh: user, then family. Re-check under the lock.
                var family = grants.lock(id);
                if (family.isEmpty()) return null;
                var f = family.get();
                if (!f.getExpiresAt().isBefore(cutoff)
                    || (f.getRefreshExpiresAt() != null && !f.getRefreshExpiresAt().isBefore(cutoff)))
                  return null;
                int t = jdbc.update("DELETE FROM oidc_token WHERE family_id = ?", id);
                int c = jdbc.update("DELETE FROM oidc_auth_code WHERE family_id = ?", id);
                jdbc.update("DELETE FROM oidc_token_family WHERE id = ?", id);
                return t + c;
              });
      if (tokens == null) continue;
      deleted.merge("oidc_token_family", 1, Integer::sum);
      deleted.merge("oidc_token", tokens, Integer::sum);
    }
  }

  private void auditLog(Map<String, Integer> deleted, Instant cutoff) {
    boolean postgres =
        Boolean.TRUE.equals(
            jdbc.execute(
                (java.sql.Connection c) ->
                    c.getMetaData()
                        .getDatabaseProductName()
                        .toLowerCase(java.util.Locale.ROOT)
                        .contains("postgres")));
    // AR-8: the activity about a held person stays while the hold lasts.
    String sql =
        "DELETE FROM audit_log WHERE id IN (SELECT l.id FROM audit_log l WHERE l.created_at < ?"
            + " AND NOT (l.target_type = 'USER' AND EXISTS (SELECT 1 FROM oidc_trail_hold h"
            + " WHERE h.user_id = l.target_id AND h.released_at IS NULL"
            + " AND (h.facts_from IS NULL OR l.created_at >= h.facts_from)"
            + " AND (h.facts_until IS NULL OR l.created_at <= h.facts_until)))"
            + " ORDER BY l.created_at LIMIT ?)";
    for (int i = 0; i < props.maxBatchesPerRun(); i++) {
      Integer n =
          tx.execute(
              status -> {
                // The append-only trigger in db/schema.sql admits deletes only in this mode.
                if (postgres) jdbc.execute("SET LOCAL auth.audit_purge = 'on'");
                return jdbc.update(sql, Timestamp.from(cutoff), props.batchSize());
              });
      deleted.merge("audit_log", n, Integer::sum);
      if (n < props.batchSize()) break;
    }
  }

  /**
   * AR-8: no active incident hold covers this row: none for the person, for every app or for the
   * app of the row's client, whose window (if any) contains the row's instant.
   */
  static String notHeld(String user, String at, String client) {
    return "NOT EXISTS (SELECT 1 FROM oidc_trail_hold h WHERE h.user_id = " + user
        + " AND h.released_at IS NULL"
        + " AND (h.facts_from IS NULL OR " + at + " >= h.facts_from)"
        + " AND (h.facts_until IS NULL OR " + at + " <= h.facts_until)"
        + " AND (h.app_code IS NULL OR h.app_code IN (SELECT a.code FROM oidc_client c"
        + " JOIN oidc_app a ON a.id = c.app_id WHERE c.client_id = " + client + ")))";
  }

  /**
   * AR-8: what was set aside when an account was erased goes when its terms end, unless an
   * incident hold keeps it: first each app's part, then the accesses no part keeps any more,
   * then the identity once nothing keeps it. Released holds and resolved erasure requests go with
   * the audit log window.
   */
  private void erasureTrail(Map<String, Integer> deleted, Instant now) {
    Timestamp cutoff = Timestamp.from(now);
    String globalHold =
        "EXISTS (SELECT 1 FROM oidc_trail_hold h WHERE h.user_id = e.user_id"
            + " AND h.released_at IS NULL AND h.app_code IS NULL)";
    String expiredIdentity =
        "SELECT e.id FROM oidc_erased_account e WHERE (e.keep_until IS NULL OR e.keep_until < ?)"
            + " AND NOT EXISTS (SELECT 1 FROM oidc_erased_account_app p WHERE p.erased_id = e.id)"
            + " AND NOT EXISTS (SELECT 1 FROM oidc_trail_hold h WHERE h.user_id = e.user_id"
            + " AND h.released_at IS NULL)";
    Integer apps =
        tx.execute(
            status ->
                jdbc.update(
                    "DELETE FROM oidc_erased_account_app WHERE keep_until < ? AND NOT EXISTS"
                        + " (SELECT 1 FROM oidc_trail_hold h JOIN oidc_erased_account e"
                        + " ON e.user_id = h.user_id WHERE e.id = oidc_erased_account_app.erased_id"
                        + " AND h.released_at IS NULL AND (h.app_code IS NULL"
                        + " OR h.app_code = oidc_erased_account_app.app_code))",
                    cutoff));
    deleted.merge("oidc_erased_account_app", apps, Integer::sum);
    Integer accesses =
        tx.execute(
            status ->
                jdbc.update(
                    "DELETE FROM oidc_erased_account_access WHERE erased_id IN (SELECT e.id FROM"
                        + " oidc_erased_account e WHERE (e.keep_until IS NULL OR e.keep_until < ?)"
                        + " AND NOT " + globalHold + ") AND NOT EXISTS (SELECT 1 FROM"
                        + " oidc_erased_account_app p WHERE p.erased_id ="
                        + " oidc_erased_account_access.erased_id"
                        + " AND p.app_code = oidc_erased_account_access.app_code)",
                    cutoff));
    deleted.merge("oidc_erased_account_access", accesses, Integer::sum);
    Integer identities =
        tx.execute(
            status -> {
              jdbc.update(
                  "DELETE FROM oidc_erased_account_access WHERE erased_id IN (" + expiredIdentity + ")",
                  cutoff);
              return jdbc.update(
                  "DELETE FROM oidc_erased_account WHERE id IN (" + expiredIdentity + ")", cutoff);
            });
    deleted.merge("oidc_erased_account", identities, Integer::sum);
    Timestamp old = Timestamp.from(now.minus(props.auditLog()));
    Integer holds =
        tx.execute(
            status ->
                jdbc.update(
                    "DELETE FROM oidc_trail_hold WHERE released_at IS NOT NULL AND released_at < ?",
                    old));
    deleted.merge("oidc_trail_hold", holds, Integer::sum);
    Integer requests =
        tx.execute(
            status ->
                jdbc.update(
                    "DELETE FROM oidc_erasure_request WHERE status <> 'PENDING' AND resolved_at < ?",
                    old));
    deleted.merge("oidc_erasure_request", requests, Integer::sum);
  }

  private void batched(Map<String, Integer> deleted, String table, String sql, Instant... cutoffs) {
    Object[] args = new Object[cutoffs.length + 1];
    for (int i = 0; i < cutoffs.length; i++) args[i] = Timestamp.from(cutoffs[i]);
    args[cutoffs.length] = props.batchSize();
    for (int i = 0; i < props.maxBatchesPerRun(); i++) {
      Integer n = tx.execute(status -> jdbc.update(sql, args));
      deleted.merge(table, n, Integer::sum);
      if (n < props.batchSize()) break;
    }
  }
}
