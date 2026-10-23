package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.EndpointPolicy;
import es.construk.authserver.jpa.entity.HttpMethodPolicy;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface EndpointPolicyRepository extends JpaRepository<EndpointPolicy, Long> {

    @Query("""
        select distinct ep
        from EndpointPolicy ep
        join fetch ep.audience a
        join fetch a.app app
        left join fetch ep.rolePermissions rp
        left join fetch rp.role r
        where app.code = :appCode
          and ep.enabled = true
        """)
    List<EndpointPolicy> findEnabledByAppCode(@Param("appCode") String appCode);

    @Query("""
        select distinct ep
        from EndpointPolicy ep
        join fetch ep.audience a
        join fetch a.app app
        left join fetch ep.rolePermissions rp
        left join fetch rp.role r
        where a.aud = :aud
          and ep.enabled = true
        """)
    List<EndpointPolicy> findEnabledByAudience(@Param("aud") String aud);

    boolean existsByAudience_Id(Long audienceId);

    @Query("""
        select distinct ep
        from EndpointPolicy ep
        join fetch ep.audience a
        join fetch a.app app
        left join fetch ep.rolePermissions rp
        left join fetch rp.role r
        where a.id = :audienceId
        """)
    List<EndpointPolicy> findByAudienceIdWithRoles(@Param("audienceId") Long audienceId);

    @Query("""
        select ep
        from EndpointPolicy ep
        join fetch ep.audience a
        join fetch a.app app
        where ep.id = :id
        """)
    Optional<EndpointPolicy> findByIdWithAudience(@Param("id") Long id);

    Optional<EndpointPolicy> findByAudience_IdAndHttpMethodAndPathPattern(Long audienceId,
                                                                          HttpMethodPolicy httpMethod,
                                                                          String pathPattern);
}
