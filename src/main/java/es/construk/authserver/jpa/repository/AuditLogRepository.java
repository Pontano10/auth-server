package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AuditLog;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLog, String> {
}
