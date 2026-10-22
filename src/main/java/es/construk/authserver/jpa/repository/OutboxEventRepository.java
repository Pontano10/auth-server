package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.OutboxEvent;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface OutboxEventRepository extends JpaRepository<OutboxEvent, String> {
  @Query("select current_timestamp")
  Instant databaseNow();

  @Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
  @Query("select e from OutboxEvent e where e.id=:id")
  Optional<OutboxEvent> findForUpdate(@Param("id") String id);

  Optional<OutboxEvent> findByEventKey(String eventKey);

  @Query(
      "select e.id from OutboxEvent e where e.status='PENDING' and e.availableAt<=:now and"
          + " (e.leaseUntil is null or e.leaseUntil<=:now) order by e.availableAt,e.id")
  List<String> due(@Param("now") Instant now, Pageable page);

  @Modifying
  @Query(
      "update OutboxEvent e set e.attempts=e.attempts+1,e.leaseToken=:token,e.leaseUntil=:until"
          + " where e.id=:id and e.status='PENDING' and e.availableAt<=:now and (e.leaseUntil is"
          + " null or e.leaseUntil<=:now)")
  int claim(
      @Param("id") String id,
      @Param("token") String token,
      @Param("now") Instant now,
      @Param("until") Instant until);

  long countByStatus(String status);

  @Query("select min(e.availableAt) from OutboxEvent e where e.status='PENDING'")
  Optional<Instant> oldestPendingSince();
}
