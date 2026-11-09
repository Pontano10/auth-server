package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.EmailLoginOverride;
import org.springframework.data.jpa.repository.JpaRepository;

public interface EmailLoginOverrideRepository extends JpaRepository<EmailLoginOverride, String> {}
