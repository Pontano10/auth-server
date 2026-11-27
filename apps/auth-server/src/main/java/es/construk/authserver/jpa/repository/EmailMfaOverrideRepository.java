package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.EmailMfaOverride;
import org.springframework.data.jpa.repository.JpaRepository;

public interface EmailMfaOverrideRepository extends JpaRepository<EmailMfaOverride, String> {}
