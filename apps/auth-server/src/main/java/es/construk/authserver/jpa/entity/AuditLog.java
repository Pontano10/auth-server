package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.Instant;

@Entity
@Table(name = "audit_log")
@Getter
@Setter
public class AuditLog {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private String id;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "actor", nullable = false, length = 128)
    private String actor; // userId o clientId

    @Column(name = "action", nullable = false, length = 64)
    private String action; // CREATE_APP, UPDATE_CLIENT, REVOKE_SESSION...

    @Column(name = "target_type", nullable = false, length = 64)
    private String targetType; // APP, CLIENT, USER, ROLE, SESSION, CONSENT

    @Column(name = "target_id", length = 256)
    private String targetId;

    @Column(name = "app_code", length = 64)
    private String appCode;

    @Column(name = "details", columnDefinition = "TEXT")
    private String details;

    @Column(name = "request_id", length = 64)
    private String requestId; // correlates with the server log; never a credential
}
