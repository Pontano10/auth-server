package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.UserAttribute;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface UserAttributeRepository extends JpaRepository<UserAttribute, Long> {
  @Query(
      "select ua from UserAttribute ua join fetch ua.def d join fetch d.app where ua.userId = :userId")
  List<UserAttribute> findAllForUser(String userId);

  @Query(
      "select ua from UserAttribute ua join fetch ua.def d join fetch d.app a"
          + " where ua.userId = :userId and a.code = :appCode")
  List<UserAttribute> findForUserAndApp(String userId, String appCode);

  Optional<UserAttribute> findByUserIdAndDef_Id(String userId, Long defId);

  @Modifying
  @Query("delete from UserAttribute ua where ua.def.id = :defId")
  void deleteByDefId(Long defId);

  @Modifying
  @Query("delete from UserAttribute ua where ua.userId = :userId")
  void deleteByUserId(String userId);
}
