package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.FactorRecoveryCode;
import java.time.Instant;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FactorRecoveryCodeRepository extends JpaRepository<FactorRecoveryCode, String> {
  void deleteByUserId(String userId);

  long countByUserIdAndConsumedAtIsNullAndExpiresAtAfter(String userId, Instant now);
}
