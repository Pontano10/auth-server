package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;

@Entity
@Table(name = "oidc_auth_success_login",
        indexes = {
                @Index(name = "idx_success_user_client_time", columnList = "user_id, client_id, at"),
                @Index(name = "idx_success_at", columnList = "at")
        })
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class AuthSuccessLogin {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name="user_id", length = 64, nullable = false)
    private String userId;

    @Column(name="client_id", length = 128, nullable = false)
    private String clientId;

    @CreationTimestamp
    @Column(name="at", nullable = false, updatable = false)
    private Instant at;

    @Column(name="device_id_hash", columnDefinition = "varbinary(32)")
    private byte[] deviceIdHash;

    @Column(name="imei_hash", columnDefinition = "varbinary(32)")
    private byte[] imeiHash;

    @Column(name="app_version", length = 64)
    private String appVersion;

    @Column(name="ip_hash", columnDefinition = "varbinary(32)")
    private byte[] ipHash;

    @Column(name="ua_hash", columnDefinition = "varbinary(32)")
    private byte[] uaHash;

    /** In the clear on purpose; emptied after the login-event retention while the hashes stay. */
    @Column(name="ip_address", length = 45)
    private String ipAddress;

    @Column(name="user_agent", length = 256)
    private String userAgent;

    /** AR-8: sid del token de identidad (vinculación sesión-cliente); se vacía con la IP. */
    @Column(name="sid", length = 36)
    private String sid;
}
