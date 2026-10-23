package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.User;
import jakarta.persistence.*;
import java.util.Optional;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

public class UserSecurityLockImpl implements UserSecurityLock {
  @PersistenceContext private EntityManager entityManager;

  @Override
  @Transactional(propagation = Propagation.MANDATORY)
  public Optional<User> findByUserIdForUpdate(String userId) {
    int isolation =
        entityManager
            .unwrap(org.hibernate.Session.class)
            .doReturningWork(java.sql.Connection::getTransactionIsolation);
    if (isolation != java.sql.Connection.TRANSACTION_READ_COMMITTED)
      throw new es.construk.authserver.exception.OAuthJsonException("temporarily_unavailable");
    User user = entityManager.find(User.class, userId);
    if (user == null) return Optional.empty();
    // A preliminary read can be stale after waiting for another transaction. A repeated
    // acquisition in this transaction must instead preserve its own unflushed changes.
    if (entityManager.getLockMode(user) != LockModeType.PESSIMISTIC_WRITE) {
      try {
        // Match locking-query AUTO flush semantics, including a subject inserted by this
        // transaction. Existing subjects must be gated before callers mutate them.
        entityManager.flush();
        entityManager.refresh(user, LockModeType.PESSIMISTIC_WRITE);
      } catch (EntityNotFoundException ex) {
        return Optional.empty();
      }
    }
    return Optional.of(user);
  }
}
