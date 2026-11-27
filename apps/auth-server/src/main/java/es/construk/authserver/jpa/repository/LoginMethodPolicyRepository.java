package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.LoginMethodPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface LoginMethodPolicyRepository extends JpaRepository<LoginMethodPolicyEntity, String> {}
