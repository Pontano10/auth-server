package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.MfaPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface MfaPolicyRepository extends JpaRepository<MfaPolicyEntity, String> {}
