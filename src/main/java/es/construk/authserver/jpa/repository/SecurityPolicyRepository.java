package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.SecurityPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface SecurityPolicyRepository extends JpaRepository<SecurityPolicyEntity, Long> {
    Optional<SecurityPolicyEntity> findByApp(App app);
}
