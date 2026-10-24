package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.OpClientBinding;
import java.util.Optional;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface OpClientBindingRepository extends JpaRepository<OpClientBinding, String> {
  java.util.List<OpClientBinding> findBySession_IdAndRevokedAtIsNull(String sessionId);
  Optional<OpClientBinding> findBySession_IdAndClient_ClientId(String sessionId, String clientId);

  @Modifying(flushAutomatically = true)
  @Query(
      "update OpClientBinding b set b.revokedAt = :at, b.revocationReason = :reason, b.version ="
          + " b.version + 1 where b.session.id = :sessionId and b.revokedAt is null")
  int revokeForSession(
      @Param("sessionId") String sessionId,
      @Param("at") java.time.Instant at,
      @Param("reason") String reason);

  @Modifying(flushAutomatically = true)
  @Query("delete from OpClientBinding b where b.client.clientId = :clientId")
  int deleteAllByClientId(@Param("clientId") String clientId);
}
