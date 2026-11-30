package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.entity.UserGroup;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface UserGroupRepository extends JpaRepository<UserGroup, Long> {
  Optional<UserGroup> findBySlug(String slug);

  boolean existsBySlug(String slug);

  long countByOwnerAppId(Long ownerAppId);

  List<UserGroup> findAllByOrderBySlug();

  /** Enabled groups the user belongs to. */
  @Query("select g from UserGroup g where :userId member of g.members and g.enabled = true order by g.slug")
  List<UserGroup> findActiveForUser(String userId);

  /** Every group the user belongs to, enabled or not (portal and personal data export). */
  @Query("select g from UserGroup g where :userId member of g.members order by g.slug")
  List<UserGroup> findAllForUser(String userId);

  /** Roles the user inherits from enabled groups. */
  @Query(
      "select r from UserGroup g join g.roles r join fetch r.app"
          + " where :userId member of g.members and g.enabled = true")
  List<Role> findInheritedRoles(String userId);

  /** Roles the user inherits from the enabled groups with one of these slugs (active group). */
  @Query(
      "select r from UserGroup g join g.roles r join fetch r.app"
          + " where :userId member of g.members and g.enabled = true and g.slug in :slugs")
  List<Role> findInheritedRolesInGroups(String userId, java.util.Collection<String> slugs);

  boolean existsByRoles_Id(Long roleId);

  /** Member count of every group, without loading the members (portal list). */
  @Query("select g.id, size(g.members) from UserGroup g")
  List<Object[]> memberCounts();

  /** Ids of the groups that grant at least one role of the app. */
  @Query("select distinct g.id from UserGroup g join g.roles r where r.app.code = :appCode")
  List<Long> findIdsGrantingRolesOf(String appCode);
}
