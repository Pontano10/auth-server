package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Consent;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ConsentRepository extends JpaRepository<Consent, String> {
  @Modifying(flushAutomatically = true)
  @Query("delete from Consent c where c.client.clientId = :clientId")
  int deleteAllByClientId(@Param("clientId") String clientId);

  Optional<Consent> findByUserUserIdAndClientClientId(String userId, String clientId);

  List<Consent> findByUserUserId(String userId);

  @Modifying(flushAutomatically = true)
  @Query("delete from Consent c where c.user.userId = :userId and c.client.clientId = :clientId")
  void deleteByUserUserIdAndClientClientId(
      @Param("userId") String userId, @Param("clientId") String clientId);

  @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
  @Query("select c from Consent c where c.user.userId = :userId and c.client.clientId = :clientId")
  Optional<Consent> findForUpdate(
      @Param("userId") String userId, @Param("clientId") String clientId);
}
