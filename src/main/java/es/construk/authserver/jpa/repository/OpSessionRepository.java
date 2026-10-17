package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.OpSession;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface OpSessionRepository extends JpaRepository<OpSession, String> {
  @EntityGraph(attributePaths = "user")
  Page<OpSession> findByUserUserId(String userId, Pageable pageable);

  @Query("select s.id from OpSession s where s.user.userId = :userId order by s.id")
  java.util.List<String> findIdsForUser(@Param("userId") String userId);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select s from OpSession s where s.id = :id")
  Optional<OpSession> findForUpdate(@Param("id") String id);
}
