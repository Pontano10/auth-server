package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.FactorRecoveryApproval;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface FactorRecoveryApprovalRepository
    extends JpaRepository<FactorRecoveryApproval, String> {
  @Query("select r.requesterId from FactorRecoveryApproval r where r.userId=:id")
  String requester(@Param("id") String userId);
}
