package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.AppAdminUser;
import es.construk.authserver.jpa.entity.AppAdminUserId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface AppAdminUserRepository extends JpaRepository<AppAdminUser, AppAdminUserId> {

    boolean existsByApp_CodeAndUser_UserId(String appCode, String userId);

    @Query("""
           select aa.app
           from AppAdminUser aa
           join aa.app a
           where aa.user.userId = :userId
           order by a.code
           """)
    List<App> findAppsManagedByUserId(@Param("userId") String userId);

    @Query("""
           select aa
           from AppAdminUser aa
           join fetch aa.user u
           join fetch aa.app a
           where a.code = :appCode
           order by u.username
           """)
    List<AppAdminUser> findByAppCodeWithUser(@Param("appCode") String appCode);

    @Modifying
    @Query("""
           delete from AppAdminUser aa
           where aa.app.code = :appCode
           """)
    void deleteByAppCode(@Param("appCode") String appCode);
}

