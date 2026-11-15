package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.User;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserRepository extends JpaRepository<User, String>, UserSecurityLock {

  Optional<User> findByUsername(String username);

  Optional<User> findByEmail(String email);

  Optional<User> findFirstByEmailIgnoreCase(String email);

  @Query(
      """
      select u
      from User u
      where (:q is null or :q = ''
         or lower(u.username) like lower(concat('%', :q, '%'))
         or lower(coalesce(u.email, '')) like lower(concat('%', :q, '%'))
         or lower(u.userId) like lower(concat('%', :q, '%'))
      )
      """)
  Page<User> search(@Param("q") String q, Pageable pageable);

  @Query(
      """
      select distinct u
      from User u
      join u.roles ur
      join ur.role r
      join r.app a
      where a.code = :appCode
        and (:q is null or :q = ''
           or lower(u.username) like lower(concat('%', :q, '%'))
           or lower(coalesce(u.email, '')) like lower(concat('%', :q, '%'))
           or lower(u.userId) like lower(concat('%', :q, '%'))
        )
      """)
  Page<User> searchByApp(@Param("appCode") String appCode, @Param("q") String q, Pageable pageable);

  @Query(
      """
      select distinct u
      from User u
      join u.roles ur
      join ur.role r
      join r.app a
      where a.code = :appCode
        and r.name = :roleName
        and (:q is null or :q = ''
           or lower(u.username) like lower(concat('%', :q, '%'))
           or lower(coalesce(u.email, '')) like lower(concat('%', :q, '%'))
           or lower(u.userId) like lower(concat('%', :q, '%'))
        )
      """)
  Page<User> searchByRole(
      @Param("appCode") String appCode,
      @Param("roleName") String roleName,
      @Param("q") String q,
      Pageable pageable);

  @Query(
      """
      select distinct u
      from User u
      join u.roles ur
      join ur.role r
      join r.app a
      where a.code = :appCode
      """)
  List<User> findByAppCode(@Param("appCode") String appCode);
}
