package es.construk.authserver.jpa.repository;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.User;
import jakarta.persistence.*;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class UserSecurityLockTest {
  @Test
  void missingAndConcurrentlyDeletedSubjectsHaveNoGate() {
    var em = mock(EntityManager.class);
    var session = mock(org.hibernate.Session.class);
    when(em.unwrap(org.hibernate.Session.class)).thenReturn(session);
    when(session.doReturningWork(any())).thenReturn(java.sql.Connection.TRANSACTION_READ_COMMITTED);
    var lock = new UserSecurityLockImpl();
    ReflectionTestUtils.setField(lock, "entityManager", em);
    assertTrue(lock.findByUserIdForUpdate("missing").isEmpty());
    var user = new User();
    when(em.find(User.class, "deleted")).thenReturn(user);
    doThrow(new EntityNotFoundException()).when(em).refresh(user, LockModeType.PESSIMISTIC_WRITE);
    assertTrue(lock.findByUserIdForUpdate("deleted").isEmpty());
  }

  @Test
  void acquiringTheGateReloadsStaleStateAndReentryPreservesOwnChanges() {
    var em = mock(EntityManager.class);
    var session = mock(org.hibernate.Session.class);
    when(em.unwrap(org.hibernate.Session.class)).thenReturn(session);
    when(session.doReturningWork(any())).thenReturn(java.sql.Connection.TRANSACTION_READ_COMMITTED);
    var lock = new UserSecurityLockImpl();
    ReflectionTestUtils.setField(lock, "entityManager", em);
    var user = new User();
    when(em.find(User.class, "u")).thenReturn(user);
    when(em.getLockMode(user)).thenReturn(LockModeType.NONE, LockModeType.PESSIMISTIC_WRITE);
    doAnswer(
            i -> {
              user.setSecurityEpoch(7);
              return null;
            })
        .when(em)
        .refresh(user, LockModeType.PESSIMISTIC_WRITE);
    assertEquals(7, lock.findByUserIdForUpdate("u").orElseThrow().getSecurityEpoch());
    user.setSecurityEpoch(8);
    assertEquals(8, lock.findByUserIdForUpdate("u").orElseThrow().getSecurityEpoch());
    verify(em, times(1)).refresh(user, LockModeType.PESSIMISTIC_WRITE);
  }

  @Test
  void incompatibleIsolationFailsBeforeAnySubjectReadOrMutation() {
    var em = mock(EntityManager.class);
    var session = mock(org.hibernate.Session.class);
    when(em.unwrap(org.hibernate.Session.class)).thenReturn(session);
    when(session.doReturningWork(any()))
        .thenReturn(java.sql.Connection.TRANSACTION_REPEATABLE_READ);
    var lock = new UserSecurityLockImpl();
    ReflectionTestUtils.setField(lock, "entityManager", em);
    assertEquals(
        "temporarily_unavailable",
        assertThrows(
                es.construk.authserver.exception.OAuthJsonException.class,
                () -> lock.findByUserIdForUpdate("u"))
            .getCode());
    verify(em, never()).find(any(), any());
  }
}
