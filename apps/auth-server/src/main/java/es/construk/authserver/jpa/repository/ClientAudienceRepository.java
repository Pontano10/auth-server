package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.ClientAudience;
import es.construk.authserver.jpa.entity.ClientAudienceId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface ClientAudienceRepository extends JpaRepository<ClientAudience, ClientAudienceId> {

    void deleteByIdClientId(String clientId);

    boolean existsByIdAudId(Long audId);

    @Query("""
            select ca
            from ClientAudience ca
            join fetch ca.audience a
            join fetch a.app app
            where ca.id.clientId = :clientId
            order by a.aud
            """)
    List<ClientAudience> findByClientIdWithAudience(@Param("clientId") String clientId);
}

