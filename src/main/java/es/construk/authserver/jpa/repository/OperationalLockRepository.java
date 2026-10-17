package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.OperationalLock;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.*;

public interface OperationalLockRepository extends JpaRepository<OperationalLock, String> {
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select l from OperationalLock l where l.name = :name")
  Optional<OperationalLock> acquire(
      @org.springframework.data.repository.query.Param("name") String name);
}
