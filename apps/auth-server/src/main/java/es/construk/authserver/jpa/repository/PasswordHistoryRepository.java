package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.PasswordHistory;
import java.util.List;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PasswordHistoryRepository extends JpaRepository<PasswordHistory, Long> {

  List<PasswordHistory> findByUserIdOrderByChangedAtDescIdDesc(String userId, Pageable pageable);

  boolean existsByUserIdAndPasswordHash(String userId, String passwordHash);

  /** Helper para traer las últimas N entradas del historial. */
  default List<PasswordHistory> findTopN(String userId, int n) {
    return findByUserIdOrderByChangedAtDescIdDesc(userId, Pageable.ofSize(n));
  }
}
