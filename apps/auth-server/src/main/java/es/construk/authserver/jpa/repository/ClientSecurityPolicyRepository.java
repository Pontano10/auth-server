package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.ClientSecurityPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ClientSecurityPolicyRepository
    extends JpaRepository<ClientSecurityPolicyEntity, String> {}
