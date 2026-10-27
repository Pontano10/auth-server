package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.SessionSecurityEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SessionSecurityRepository extends JpaRepository<SessionSecurityEntity, String> {}
