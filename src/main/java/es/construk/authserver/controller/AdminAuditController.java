package es.construk.authserver.controller;

import es.construk.authserver.jpa.entity.AuditLog;
import es.construk.authserver.jpa.repository.AuditLogRepository;
import es.construk.authserver.service.AuditLogService;
import java.time.Instant;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** OPS-02: read-only export of the audit trail for superadmins; each export is audited too. */
@RestController
@RequestMapping("/admin/superadmin")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminAuditController {
  static final int MAX_LIMIT = 1000;

  private final AuditLogRepository auditLogs;
  private final AuditLogService audit;

  public record AuditEntry(
      String id,
      Instant createdAt,
      String actor,
      String action,
      String targetType,
      String targetId,
      String appCode,
      String requestId,
      String details) {
    static AuditEntry of(AuditLog log) {
      return new AuditEntry(
          log.getId(),
          log.getCreatedAt(),
          log.getActor(),
          log.getAction(),
          log.getTargetType(),
          log.getTargetId(),
          log.getAppCode(),
          log.getRequestId(),
          log.getDetails());
    }
  }

  /** Newest first, in the half-open window [from, to). */
  @GetMapping("/audit")
  public List<AuditEntry> export(
      @RequestParam Instant from,
      @RequestParam Instant to,
      @RequestParam(defaultValue = "200") int limit) {
    if (!from.isBefore(to) || limit < 1 || limit > MAX_LIMIT)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_audit_window");
    var rows =
        auditLogs
            .findByCreatedAtGreaterThanEqualAndCreatedAtLessThanOrderByCreatedAtDesc(
                from, to, PageRequest.of(0, limit))
            .stream()
            .map(AuditEntry::of)
            .toList();
    audit.record("AUDIT_EXPORT", "AUDIT", null, null, from + "/" + to + " rows=" + rows.size());
    return rows;
  }
}
