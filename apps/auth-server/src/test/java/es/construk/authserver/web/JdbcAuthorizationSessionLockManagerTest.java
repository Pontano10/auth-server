package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class JdbcAuthorizationSessionLockManagerTest {
  private static final String TRY_LOCK = "select pg_try_advisory_lock(?, ?)";
  private static final String UNLOCK = "select pg_advisory_unlock(?, ?)";
  private final DataSource dataSource = mock(DataSource.class);
  private final SharedStateKeyHasher hasher = new SharedStateKeyHasher("lock-test-pepper-with-at-least-32-characters");
  private final Connection connection = mock(Connection.class);
  private final PreparedStatement tryStatement = mock(PreparedStatement.class);
  private final PreparedStatement unlockStatement = mock(PreparedStatement.class);
  private final ResultSet tryResult = mock(ResultSet.class);
  private final ResultSet unlockResult = mock(ResultSet.class);

  @Test
  void holdsConnectionUntilLeaseClosesAndUnlocksOnlyOnce() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(connection.prepareStatement(UNLOCK)).thenReturn(unlockStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(unlockStatement.executeQuery()).thenReturn(unlockResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(true);
    when(unlockResult.next()).thenReturn(true);
    when(unlockResult.getBoolean(1)).thenReturn(true);

    var lease = manager(Duration.ofSeconds(1)).acquire("session-1");
    verify(connection, never()).close();

    lease.close();
    lease.close();

    verify(unlockStatement, times(1)).executeQuery();
    verify(connection).close();
  }

  @Test
  void aBusySessionTimesOutAndReturnsEachFailedConnection() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(false);

    assertThrows(
        JdbcAuthorizationSessionLockManager.LockTimeoutException.class,
        () -> manager(Duration.ofNanos(1)).acquire("session-1"));

    verify(connection).close();
  }

  @Test
  void missingTryLockResultTimesOut() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(tryResult.next()).thenReturn(false);

    assertThrows(
        JdbcAuthorizationSessionLockManager.LockTimeoutException.class,
        () -> manager(Duration.ofNanos(1)).acquire("session-1"));

    verify(connection).close();
  }

  @Test
  void databaseFailureIsUnavailableAndDoesNotFallBackToLocalLocking() throws Exception {
    when(dataSource.getConnection()).thenThrow(new SQLException("database unavailable"));

    assertThrows(
        JdbcAuthorizationSessionLockManager.LockUnavailableException.class,
        () -> manager(Duration.ofSeconds(1)).acquire("session-1"));
  }

  @Test
  void failureAfterCheckoutAbortsAndReturnsTheConnection() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    doThrow(new SQLException("connection setup failed")).when(connection).setAutoCommit(true);

    assertThrows(
        JdbcAuthorizationSessionLockManager.LockUnavailableException.class,
        () -> manager(Duration.ofSeconds(1)).acquire("session-1"));

    verify(connection).abort(any());
    verify(connection).close();
  }

  @Test
  void rejectedAdvisoryUnlockAbortsThePooledConnection() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(connection.prepareStatement(UNLOCK)).thenReturn(unlockStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(unlockStatement.executeQuery()).thenReturn(unlockResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(true);
    when(unlockResult.next()).thenReturn(true);
    when(unlockResult.getBoolean(1)).thenReturn(false);

    var lease = manager(Duration.ofSeconds(1)).acquire("session-1");
    assertThrows(JdbcAuthorizationSessionLockManager.LockUnavailableException.class, lease::close);

    verify(connection).abort(any());
    verify(connection).close();
  }

  @Test
  void missingUnlockResultAbortsThePooledConnection() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(connection.prepareStatement(UNLOCK)).thenReturn(unlockStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(unlockStatement.executeQuery()).thenReturn(unlockResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(true);
    when(unlockResult.next()).thenReturn(false);

    var lease = manager(Duration.ofSeconds(1)).acquire("session-1");
    assertThrows(JdbcAuthorizationSessionLockManager.LockUnavailableException.class, lease::close);

    verify(connection).abort(any());
    verify(connection).close();
  }

  @Test
  void connectionCloseFailureAfterUnlockIsSurfacedAndAborted() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(connection.prepareStatement(UNLOCK)).thenReturn(unlockStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(unlockStatement.executeQuery()).thenReturn(unlockResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(true);
    when(unlockResult.next()).thenReturn(true);
    when(unlockResult.getBoolean(1)).thenReturn(true);
    doThrow(new SQLException("pool return failed")).when(connection).close();

    var lease = manager(Duration.ofSeconds(1)).acquire("session-1");
    assertThrows(JdbcAuthorizationSessionLockManager.LockUnavailableException.class, lease::close);

    verify(connection).abort(any());
  }

  @Test
  void invalidIdentifiersAndTimeoutConfigurationAreRejected() {
    assertThrows(IllegalArgumentException.class, () -> manager(Duration.ofSeconds(1)).acquire(" "));
    assertThrows(IllegalArgumentException.class, () -> manager(Duration.ofSeconds(1)).acquire(null));
    assertThrows(
        IllegalArgumentException.class,
        () -> manager(Duration.ofSeconds(1)).acquire("x".repeat(257)));
    assertThrows(IllegalArgumentException.class, () -> manager(null));
    assertThrows(IllegalArgumentException.class, () -> manager(Duration.ofSeconds(-1)));
    assertThrows(IllegalArgumentException.class, () -> manager(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> manager(Duration.ofSeconds(31)));
  }

  @Test
  void concurrentUntrustedSessionIdsCannotConsumeReservedPoolCapacity() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(connection.prepareStatement(UNLOCK)).thenReturn(unlockStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(unlockStatement.executeQuery()).thenReturn(unlockResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(true);
    when(unlockResult.next()).thenReturn(true);
    when(unlockResult.getBoolean(1)).thenReturn(true);
    var bounded = manager(Duration.ofMillis(100), 2, 4, 1);
    var requests = Executors.newSingleThreadExecutor();
    try (var first = bounded.acquire("untrusted-missing-session-1")) {
      var second =
          requests.submit(
              () ->
                  assertThrows(
                      JdbcAuthorizationSessionLockManager.LockTimeoutException.class,
                      () -> bounded.acquire("untrusted-missing-session-2")));

      assertNotNull(second.get(120, TimeUnit.SECONDS));
      verify(dataSource, times(1)).getConnection();
    } finally {
      requests.shutdownNow();
    }
  }

  @Test
  void permitIsReleasedWhenTryLockStatementCleanupFails() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(connection.prepareStatement(UNLOCK)).thenReturn(unlockStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(unlockStatement.executeQuery()).thenReturn(unlockResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(true);
    when(unlockResult.next()).thenReturn(true);
    when(unlockResult.getBoolean(1)).thenReturn(true);
    doThrow(new SQLException("statement close failed")).doNothing().when(tryStatement).close();
    var bounded = manager(Duration.ofSeconds(1), 2, 4, 1);

    assertThrows(
        JdbcAuthorizationSessionLockManager.LockUnavailableException.class,
        () -> bounded.acquire("session-1"));
    var lease = bounded.acquire("session-2");

    lease.close();
    verify(dataSource, times(2)).getConnection();
  }

  @Test
  void lockCapacityConfigurationMustReserveDownstreamPoolCapacity() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            new JdbcAuthorizationSessionLockManager(
                dataSource, hasher, Duration.ofSeconds(1), 2, 4, 2));
  }

  @Test
  void interruptedWaitRestoresTheInterruptFlag() throws Exception {
    when(dataSource.getConnection()).thenReturn(connection);
    when(connection.prepareStatement(TRY_LOCK)).thenReturn(tryStatement);
    when(tryStatement.executeQuery()).thenReturn(tryResult);
    when(tryResult.next()).thenReturn(true);
    when(tryResult.getBoolean(1)).thenReturn(false);
    Thread.currentThread().interrupt();
    try {
      assertThrows(
          JdbcAuthorizationSessionLockManager.LockUnavailableException.class,
          () -> manager(Duration.ofSeconds(1)).acquire("session-1"));
      assertTrue(Thread.currentThread().isInterrupted());
    } finally {
      Thread.interrupted();
    }
  }

  private JdbcAuthorizationSessionLockManager manager(Duration timeout) {
    return manager(timeout, 10, 4, 2);
  }

  private JdbcAuthorizationSessionLockManager manager(
      Duration timeout, int maximumPoolSize, int maxConcurrentLocks, int reservedConnections) {
    return new JdbcAuthorizationSessionLockManager(
        dataSource, hasher, timeout, maximumPoolSize, maxConcurrentLocks, reservedConnections);
  }
}
