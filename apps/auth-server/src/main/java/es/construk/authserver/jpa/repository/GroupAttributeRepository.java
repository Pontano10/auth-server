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

  /** Values of one app for several groups in one query, in a stable order (token claims). */
  @Query(
      "select ga from GroupAttribute ga join fetch ga.def d join fetch d.app a"
          + " where ga.groupId in :groupIds and a.code = :appCode order by ga.groupId, d.key")
  List<GroupAttribute> findForGroupsAndApp(java.util.Collection<Long> groupIds, String appCode);

  /** Every value of one app, whatever the group (machine group list). */
  @Query(
      "select ga from GroupAttribute ga join fetch ga.def d join fetch d.app a"
          + " where a.code = :appCode")
  List<GroupAttribute> findForApp(String appCode);

  /** Every value with its definition and app, for the configuration export. */
  @Query("select ga from GroupAttribute ga join fetch ga.def d join fetch d.app")
  List<GroupAttribute> findAllWithDefinitions();

  Optional<GroupAttribute> findByGroupIdAndDef_Id(Long groupId, Long defId);

  @Modifying
  @Query("delete from GroupAttribute ga where ga.def.id = :defId")
  void deleteByDefId(Long defId);

  @Modifying
  @Query("delete from GroupAttribute ga where ga.groupId = :groupId")
  void deleteByGroupId(Long groupId);
}
