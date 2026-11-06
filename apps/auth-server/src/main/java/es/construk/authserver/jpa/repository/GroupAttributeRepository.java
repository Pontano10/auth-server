package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.GroupAttribute;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface GroupAttributeRepository extends JpaRepository<GroupAttribute, Long> {
  @Query(
      "select ga from GroupAttribute ga join fetch ga.def d join fetch d.app"
          + " where ga.groupId = :groupId")
  List<GroupAttribute> findAllForGroup(Long groupId);

  @Query(
      "select ga from GroupAttribute ga join fetch ga.def d join fetch d.app a"
          + " where ga.groupId = :groupId and a.code = :appCode")
  List<GroupAttribute> findForGroupAndApp(Long groupId, String appCode);

  Optional<GroupAttribute> findByGroupIdAndDef_Id(Long groupId, Long defId);

  @Modifying
  @Query("delete from GroupAttribute ga where ga.def.id = :defId")
  void deleteByDefId(Long defId);

  @Modifying
  @Query("delete from GroupAttribute ga where ga.groupId = :groupId")
  void deleteByGroupId(Long groupId);
}
