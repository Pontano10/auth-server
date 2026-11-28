package es.construk.authserver.web;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Acquires a PostgreSQL session-level advisory lock before Spring Session loads the OP session.
 * The connection stays checked out until the request, including Spring Session's save, completes.
 */
@Component
@ConditionalOnProperty(name = "app.shared-state.mode", havingValue = "jdbc", matchIfMissing = true)
@Slf4j
public class JdbcAuthorizationSessionLockManager implements AuthorizationSessionLock {
  private static final Duration MAX_WAIT = Duration.ofSeconds(30);
  private static final String TRY_LOCK = "select pg_try_advisory_lock(?, ?)";
  private static final String UNLOCK = "select pg_advisory_unlock(?, ?)";

  private final DataSource dataSource;
  private final SharedStateKeyHasher keyHasher;
  private final Duration waitTimeout;
  private final Semaphore connectionPermits;

  public JdbcAuthorizationSessionLockManager(
      DataSource dataSource,
      SharedStateKeyHasher keyHasher,
      Duration waitTimeout) {
    this(dataSource, keyHasher, waitTimeout, 10, 4, 2);
  }

  @Autowired
  public JdbcAuthorizationSessionLockManager(
      DataSource dataSource,
      SharedStateKeyHasher keyHasher,
      @Value("${app.shared-state.session-lock.wait-timeout:5s}") Duration waitTimeout,
      @Value("${spring.datasource.hikari.maximum-pool-size:20}") int maximumPoolSize,
      @Value("${app.shared-state.session-lock.max-concurrent-locks:9}") int maxConcurrentLocks,
      @Value("${app.shared-state.session-lock.reserved-connections:2}") int reservedConnections) {
    if (waitTimeout == null
        || waitTimeout.isNegative()
        || waitTimeout.isZero()
        || waitTimeout.compareTo(MAX_WAIT) > 0) {
      throw new IllegalArgumentException("OP session lock timeout must be between 1 ms and 30 s");
    }
    if (maximumPoolSize < 1
        || maxConcurrentLocks < 1
        || reservedConnections < 1
        || maximumPoolSize <= reservedConnections) {
      throw new IllegalArgumentException(
          "OP session lock capacity must leave at least one connection for downstream queries");
    }
    this.dataSource = dataSource;
    this.keyHasher = keyHasher;
    this.waitTimeout = waitTimeout;
    this.connectionPermits =
        new Semaphore(Math.min(maxConcurrentLocks, maximumPoolSize - reservedConnections), true);
  }

  @Override
  public AuthorizationSessionLock.Lease acquire(String sessionId) {
    if (sessionId == null || sessionId.isBlank() || sessionId.length() > 256)
      throw new IllegalArgumentException("Invalid OP session id");

    var key = keyHasher.authorizationSessionLock(sessionId);
    long deadline = System.nanoTime() + waitTimeout.toNanos();
    long pauseMillis = 10;
    while (true) {
      acquireConnectionPermit(deadline);
      Connection connection = null;
      boolean retainedPermit = false;
      try {
        connection = dataSource.getConnection();
        connection.setAutoCommit(true);
        boolean acquired = false;
        try (PreparedStatement statement = connection.prepareStatement(TRY_LOCK)) {
          statement.setInt(1, key.first());
          statement.setInt(2, key.second());
          statement.setQueryTimeout(2);
          try (ResultSet result = statement.executeQuery()) {
            acquired = result.next() && result.getBoolean(1);
          }
        }
        if (acquired) {
          retainedPermit = true;
          return new Lock(connection, key, connectionPermits);
        }
        connection.close();
        connection = null;
      } catch (SQLException ex) {
        if (connection != null) abort(connection, ex);
        closeAfterAcquireFailure(connection, ex);
        throw new LockUnavailableException(ex);
      } finally {
        if (!retainedPermit) connectionPermits.release();
      }

      long remaining = deadline - System.nanoTime();
      if (remaining <= 0) throw new LockTimeoutException();
      try {
        long remainingMillis = Math.max(1, Duration.ofNanos(remaining).toMillis());
        Thread.sleep(Math.min(pauseMillis, remainingMillis));
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
        throw new LockUnavailableException(ex);
      }
      pauseMillis = Math.min(100, pauseMillis * 2);
    }
  }

  private void acquireConnectionPermit(long deadline) {
    if (connectionPermits.tryAcquire()) return;
    long remaining = deadline - System.nanoTime();
    if (remaining <= 0) throw new LockTimeoutException();
    try {
      if (!connectionPermits.tryAcquire(remaining, TimeUnit.NANOSECONDS))
        throw new LockTimeoutException();
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new LockUnavailableException(ex);
    }
  }

  private static void closeAfterAcquireFailure(Connection connection, SQLException original) {
    if (connection == null) return;
    try {
      connection.close();
    } catch (SQLException closeFailure) {
      original.addSuppressed(closeFailure);
      abort(connection, closeFailure);
    }
  }

  private static void abort(Connection connection, SQLException original) {
    try {
      connection.abort(Runnable::run);
    } catch (SQLException abortFailure) {
      original.addSuppressed(abortFailure);
      log.warn(
          "Could not abort a failed OP session lock connection ({})",
          abortFailure.getClass().getSimpleName());
    }
  }

  public static class LockUnavailableException extends RuntimeException {
    public LockUnavailableException(Throwable cause) {
      super("OP session lock is unavailable", cause);
    }
  }

  public static final class LockTimeoutException extends LockUnavailableException {
    public LockTimeoutException() {
      super(null);
    }
  }

  private static final class Lock implements AuthorizationSessionLock.Lease {
    private final Connection connection;
    private final SharedStateKeyHasher.AdvisoryLockKey key;
    private final Semaphore connectionPermits;
    private boolean closed;

    private Lock(
        Connection connection,
        SharedStateKeyHasher.AdvisoryLockKey key,
        Semaphore connectionPermits) {
      this.connection = connection;
      this.key = key;
      this.connectionPermits = connectionPermits;
    }

    @Override
    public synchronized void close() {
      if (closed) return;
      closed = true;
      SQLException failure = null;
      try (PreparedStatement statement = connection.prepareStatement(UNLOCK)) {
        statement.setInt(1, key.first());
        statement.setInt(2, key.second());
        try (ResultSet result = statement.executeQuery()) {
          if (!result.next() || !result.getBoolean(1))
            throw new SQLException("PostgreSQL did not release the OP session lock");
        }
      } catch (SQLException ex) {
        failure = ex;
        abort(connection, ex);
      }
      try {
        connection.close();
      } catch (SQLException ex) {
        if (failure == null) failure = ex;
        else failure.addSuppressed(ex);
        abort(connection, ex);
      } finally {
        connectionPermits.release();
      }
      if (failure != null) throw new LockUnavailableException(failure);
    }
  }
}
