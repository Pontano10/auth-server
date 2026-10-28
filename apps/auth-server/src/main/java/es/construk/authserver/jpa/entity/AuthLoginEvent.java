package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;

@Entity
@Table(name = "oidc_auth_login_event",
        indexes = {
                @Index(name = "idx_event_user_client_time", columnList = "user_id, client_id, created_at"),
                @Index(name = "idx_event_created", columnList = "created_at")
        })
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class AuthLoginEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name="user_id", length = 64)
    private String userId;

    @Column(name="client_id", length = 128)
    private String clientId;

    @Enumerated(EnumType.STRING)
    @Column(name="kind", nullable = false, length = 16)
    private AuthEventKind kind;

    @Column(name="success", nullable = false)
    private boolean success;

    @Column(name="reason", length = 64)
    private String reason; // BAD_PASSWORD, MFA_CODE_MISMATCH, LOCKED, EXPIRED_PWD, ...

    @Column(name="ip_hash", columnDefinition = "varbinary(32)")
    private byte[] ipHash;

    @Column(name="ua_hash", columnDefinition = "varbinary(32)")
    private byte[] uaHash;

    /** In the clear on purpose (legal claims, security review); removed with the row. */
    @Column(name="ip_address", length = 45)
    private String ipAddress;

    @Column(name="user_agent", length = 256)
    private String userAgent;

    @CreationTimestamp
    @Column(name="created_at", nullable = false, updatable = false)
    private Instant createdAt;
}
