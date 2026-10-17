package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AuthCode;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuthCodeRepository extends JpaRepository<AuthCode, String> {
  @Modifying(flushAutomatically = true)
  @Query("update AuthCode c set c.used = true where c.binding.session.id = :sessionId")
  int invalidateForSession(@Param("sessionId") String sessionId);

  @Modifying(flushAutomatically = true)
  @Query("delete from AuthCode c where c.client.clientId = :clientId")
  int deleteAllByClientId(@Param("clientId") String clientId);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select c from AuthCode c where c.code = :code")
  Optional<AuthCode> findByCodeForUpdate(@Param("code") String code);

  @Modifying
  @Query("update AuthCode c set c.used = true where c.user.userId = :userId and c.used = false")
  int invalidateAllForUser(@Param("userId") String userId);

  @Modifying(flushAutomatically = true)
  @Query(
      "update AuthCode c set c.used = true where c.user.userId = :userId and c.client.clientId ="
          + " :clientId")
  int invalidateForUserAndClient(
      @Param("userId") String userId, @Param("clientId") String clientId);
}
