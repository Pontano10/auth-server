package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.TokenFamily;
import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.*;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface TokenFamilyRepository extends JpaRepository<TokenFamily, String> {
  @Query(
      value =
          "select f from TokenFamily f where f.grant.user.userId = :userId"
              + " and exists (select t.id from Token t where t.family = f and "
              + TokenRepository.USABLE
              + ")",
      countQuery =
          "select count(f) from TokenFamily f where f.grant.user.userId = :userId"
              + " and exists (select t.id from Token t where t.family = f and "
              + TokenRepository.USABLE
              + ")")
  Page<TokenFamily> findUsablePage(
      @Param("userId") String userId, @Param("now") Instant now, Pageable pageable);

  @Query(
      "select f.id from TokenFamily f where f.grant.binding.session.id = :sessionId order by f.id")
  List<String> findIdsForSession(@Param("sessionId") String sessionId);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select f from TokenFamily f where f.id = :id")
  Optional<TokenFamily> findForUpdate(@Param("id") String id);

  @Query(
      "select f.id from TokenFamily f where f.grant.user.userId = :userId and (:clientId is null or"
          + " f.grant.client.clientId = :clientId) order by f.id")
  List<String> findIdsForUser(@Param("userId") String userId, @Param("clientId") String clientId);

  @Modifying(flushAutomatically = true)
  @Query("delete from TokenFamily f where f.grant.client.clientId = :clientId")
  int deleteAllByClientId(@Param("clientId") String clientId);
}
