package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface GlobalSecurityPolicyRepository extends JpaRepository<GlobalSecurityPolicyEntity, Short> {
}

