package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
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
    return new JdbcAuthorizationSessionLockManager(dataSource, hasher, timeout);
  }
}
