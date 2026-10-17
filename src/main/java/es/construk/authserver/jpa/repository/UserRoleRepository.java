package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface UserRoleRepository extends JpaRepository<UserRole, UserRoleId> {

    @Query("""
           select ur
           from UserRole ur
           join fetch ur.role r
           join fetch r.app a
           where ur.id.userId = :userId
           """)
    List<UserRole> findByIdUserId(@Param("userId") String userId);

    @Query("""
           select (count(ur) > 0)
           from UserRole ur
           join ur.role r
           join r.app a
           where ur.id.userId = :userId
             and a.code = :appCode
             and r.name = :roleName
           """)
    boolean existsByUserIdAndAppCodeAndRoleName(@Param("userId") String userId,
                                                @Param("appCode") String appCode,
                                                @Param("roleName") String roleName);

    boolean existsByRole_Id(Long roleId);
}
