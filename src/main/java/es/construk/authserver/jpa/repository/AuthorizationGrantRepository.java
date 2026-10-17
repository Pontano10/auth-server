package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AuthorizationGrant;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface AuthorizationGrantRepository extends JpaRepository<AuthorizationGrant, String> {
  @Modifying(flushAutomatically = true)
  @Query("delete from AuthorizationGrant g where g.client.clientId = :clientId")
  int deleteAllByClientId(@Param("clientId") String clientId);
}
