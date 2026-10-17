package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Role;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface RoleRepository extends JpaRepository<Role, Long> {

    @Query("""
           select r
           from Role r
           join fetch r.app a
           where a.code = :appCode
           """)
    List<Role> findByAppCode(@Param("appCode") String appCode);

    @Query("""
           select r
           from Role r
           join r.app a
           where a.code = :appCode
           """)
    List<Role> findByAppCode(@Param("appCode") String appCode, Sort sort);

    @Query("""
           select r
           from Role r
           join fetch r.app a
           where a.code = :appCode
           and r.name = :name
           """)
    Optional<Role> findByAppCodeAndName(@Param("appCode") String appCode,
                                        @Param("name") String name);
}
