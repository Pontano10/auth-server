package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.ServiceAccessToken;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ServiceAccessTokenRepository
    extends JpaRepository<ServiceAccessToken, String> {
  Optional<ServiceAccessToken> findByAccessToken(String accessToken);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select t from ServiceAccessToken t where t.accessToken = :accessToken")
  Optional<ServiceAccessToken> findByAccessTokenForUpdate(
      @Param("accessToken") String accessToken);

  @Modifying(flushAutomatically = true)
  @Query("delete from ServiceAccessToken t where t.client.clientId = :clientId")
  int deleteAllByClientId(@Param("clientId") String clientId);
}
