package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Audience;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.List;

public interface AudienceRepository extends JpaRepository<Audience, Long> {
    Optional<Audience> findByAud(String aud);

    List<Audience> findByApp_Code(String appCode);

    @Query(value = """
            select a.aud
            from oidc_aud a
            join oidc_client_audience ca on ca.aud_id = a.id
            where ca.client_id = :clientId
            order by a.aud
            """, nativeQuery = true)
    List<String> findAudValuesByClientId(@Param("clientId") String clientId);
}
