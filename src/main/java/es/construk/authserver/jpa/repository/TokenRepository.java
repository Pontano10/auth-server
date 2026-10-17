package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Token;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface TokenRepository extends JpaRepository<Token, String> {
  @Modifying(flushAutomatically = true)
  @Query("update Token t set t.revoked = true where t.family.id = :familyId")
  int revokeFamily(@Param("familyId") String familyId);

  @Modifying(flushAutomatically = true)
  @Query("delete from Token t where t.client.clientId = :clientId")
  int deleteAllByClientId(@Param("clientId") String clientId);

  Optional<Token> findByAccessToken(String accessToken);

  Optional<Token> findByRefreshToken(String refreshToken);

  // One predicate is shared by family pagination and its bounded credential fetch.
  String USABLE =
      "t.revoked = false and t.reuseDetected = false and t.user.enabled = true"
          + " and t.family.revokedAt is null and t.family.reuseDetected = false"
          + " and t.family.grant.revokedAt is null and t.family.expiresAt > :now"
          + " and t.family.grant.expiresAt > :now"
          + " and t.family.grant.securityEpoch = t.user.securityEpoch"
          + " and t.family.grant.user = t.user and t.family.grant.client = t.client"
          + " and (t.expiresAt > :now or (t.refreshToken is not null"
          + " and t.replacedByRefreshId is null and t.refreshExpiresAt > :now))";

  @Query(
      "select t from Token t join fetch t.family f join fetch f.grant g"
          + " join fetch t.user join fetch t.client c left join fetch c.app"
          + " left join fetch g.binding b left join fetch b.session"
          + " where f.id in :ids and "
          + USABLE)
  List<Token> findUsableByFamilies(
      @Param("ids") List<String> ids, @Param("now") java.time.Instant now);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select t from Token t where t.refreshToken = :refreshToken")
  Optional<Token> findByRefreshTokenForUpdate(@Param("refreshToken") String refreshToken);

  List<Token> findByUser_UserId(String userId);
}
