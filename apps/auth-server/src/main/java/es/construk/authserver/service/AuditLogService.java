package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.AuditLog;
import es.construk.authserver.jpa.repository.AuditLogRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.time.Instant;

@Service
@RequiredArgsConstructor
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;

    public void record(String action, String targetType, String targetId, String appCode, String details) {
        AuditLog log = new AuditLog();
        log.setCreatedAt(Instant.now());
        log.setActor(currentActor());
        log.setAction(action);
        log.setTargetType(targetType);
        log.setTargetId(targetId);
        log.setAppCode(appCode);
        log.setDetails(details);
        log.setRequestId(org.slf4j.MDC.get(es.construk.authserver.web.RequestCorrelationFilter.MDC_KEY));
        auditLogRepository.save(log);
    }

    private String currentActor() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || auth.getName() == null) {
            return "SYSTEM";
        }
        return auth.getName();
    }
}
