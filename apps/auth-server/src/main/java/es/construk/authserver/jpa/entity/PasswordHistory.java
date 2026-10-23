package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;

@Entity
@Table(name = "oidc_password_history",
        indexes = {
                @Index(name = "idx_hist_user_changed", columnList = "user_id, changed_at")
        })
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class PasswordHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name="user_id", length = 64, nullable = false)
    private String userId;

    @Column(name="password_hash", length = 120, nullable = false)
    private String passwordHash; // BCrypt

    @CreationTimestamp
    @Column(name="changed_at", nullable = false, updatable = false)
    private Instant changedAt;
}
