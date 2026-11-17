package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.UserAppBlock;
import es.construk.authserver.jpa.entity.UserAppKey;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserAppBlockRepository extends JpaRepository<UserAppBlock, UserAppKey> {
  /** People blocked in one app (P2.15), for listings that show the state per app. */
  @org.springframework.data.jpa.repository.Query(
      "select b.id.userId from UserAppBlock b join App a on a.id = b.id.appId where a.code = :appCode")
  java.util.Set<String> findUserIdsByAppCode(
      @org.springframework.data.repository.query.Param("appCode") String appCode);
}
