package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.IdentityNotification;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.*;

public interface IdentityNotificationRepository
    extends JpaRepository<IdentityNotification, String> {
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select n from IdentityNotification n where n.id=:id")
  Optional<IdentityNotification> findForUpdate(String id);

  long countByUserIdAndPurposeAndExpiresAtAfter(
      String userId, String purpose, java.time.Instant now);

  @Modifying(flushAutomatically = true)
  @Query(
      "update IdentityNotification n set n.cancelledAt=:now where n.userId=:userId"
          + " and n.purpose in :purposes and n.consumedAt is null"
          + " and n.cancelledAt is null")
  int cancelEmailChallenges(String userId, java.util.List<String> purposes, java.time.Instant now);
}
