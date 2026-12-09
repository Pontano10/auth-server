package es.construk.authserver.web;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import javax.sql.DataSource;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Connections for writes that must commit on their own while the request's transaction is still
 * open: rate-limit counters and client-assertion replay IDs (PERF-02).
 *
 * <p>They used to run as {@code REQUIRES_NEW} on the main pool. Every token, introspection and
 * revocation request opens its transaction, authenticates the client and then charges the
 * client's rate limit, so each one held a pooled connection while it asked the same pool for a
 * second one. With as many of those requests in flight as the pool has connections, every
 * connection was "idle in transaction" waiting for another one: the instance stopped for the
 * 30 s Hikari timeout and took minutes to drain (load test of 08-12-2026, x20). A small pool of its
 * own breaks that cycle: whoever holds one of these connections never waits for the main pool.
 *
 * <p>The pool copies the main pool's connection settings and lowers its size; the main pool shrinks
 * by the same amount by default, so the instance does not open more database connections than before.
 * When the main data source is not Hikari (some tests), the writes fall back to the old behaviour.
 */
@Component
@ConditionalOnProperty(name = "app.shared-state.mode", havingValue = "jdbc", matchIfMissing = true)
@Slf4j
public class IndependentWriteConnections implements DisposableBean {
  private final HikariDataSource ownPool;
  private final JdbcTemplate jdbc;
  private final TransactionTemplate transactions;

  @Autowired
  public IndependentWriteConnections(
      DataSource mainDataSource,
      @Value("${app.shared-state.independent-writes.pool-size:2}") int poolSize) {
    if (poolSize < 1 || poolSize > 20)
      throw new IllegalArgumentException("Independent write pool size must be between 1 and 20");
    DataSource target = mainDataSource;
    HikariDataSource created = null;
    if (mainDataSource instanceof HikariDataSource main && main.getJdbcUrl() != null) {
      var config = new HikariConfig();
      main.copyStateTo(config);
      config.setPoolName("auth-independent-writes");
      config.setMaximumPoolSize(poolSize);
      config.setMinimumIdle(Math.min(1, poolSize));
      config.setAutoCommit(true);
      // Same lazy start as the main pool: a database that is still starting must not stop the app.
      config.setInitializationFailTimeout(-1);
      // Statements here are one-row upserts and inserts: if they cannot get a connection within a
      // few seconds, failing closed is better than holding the caller's main connection for 30 s.
      config.setConnectionTimeout(Math.min(main.getConnectionTimeout(), 5_000));
      // Primero la fábrica: Hikari rechaza setMetricRegistry si ya hay una fábrica (p. ej. Micrometer).
      config.setMetricsTrackerFactory(null);
      config.setMetricRegistry(null);
      config.setHealthCheckRegistry(null);
      created = new HikariDataSource(config);
      target = created;
    } else {
      log.info("Independent writes share the main data source (it is not a Hikari pool)");
    }
    this.ownPool = created;
    this.jdbc = new JdbcTemplate(target);
    var template = new TransactionTemplate(new DataSourceTransactionManager(target));
    template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    template.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    this.transactions = template;
  }

  /** For callers built by hand around one data source (tests, a second simulated node). */
  public IndependentWriteConnections(JdbcTemplate jdbc) {
    this.ownPool = null;
    this.jdbc = jdbc;
    DataSource dataSource = jdbc.getDataSource();
    if (dataSource == null) {
      this.transactions = null;
    } else {
      var template = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
      template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
      this.transactions = template;
    }
  }

  public JdbcTemplate jdbc() {
    return jdbc;
  }

  /** Runs the work in its own transaction, committed before this method returns. */
  public TransactionOperations transactions() {
    return transactions == null ? TransactionOperations.withoutTransaction() : transactions;
  }

  public boolean ownPool() {
    return ownPool != null;
  }

  @Override
  public void destroy() {
    if (ownPool != null) ownPool.close();
  }
}
