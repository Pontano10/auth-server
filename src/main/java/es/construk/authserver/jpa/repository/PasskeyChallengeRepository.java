package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.PasskeyChallenge;
import java.time.Instant;
import org.springframework.data.jpa.repository.*;

public interface PasskeyChallengeRepository extends JpaRepository<PasskeyChallenge, String> {
  @Modifying
  @Query(
      "update PasskeyChallenge c set c.consumedAt=:now where c.userId=:user and c.opSessionId=:op"
          + " and c.transactionId=:tx and c.purpose=:purpose and c.consumedAt is null")
  void invalidate(String user, String op, String tx, String purpose, Instant now);

  void deleteByUserIdAndExpiresAtBefore(String userId, Instant expiresAt);
}
