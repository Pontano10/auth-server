package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

@Entity
@Table(name = "oidc_security_policy")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SecurityPolicyEntity {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "app_id", nullable = false)
  private App app; // puede ser null para políticas globales

  @Column(name = "max_pwd_attempts", nullable = false)
  @lombok.Builder.Default
  private int maxPwdAttempts = 5;

  @Column(name = "max_mfa_attempts", nullable = false)
  @lombok.Builder.Default
  private int maxMfaAttempts = 5;

  @Column(name = "pwd_history_size", nullable = false)
  @lombok.Builder.Default
  private int pwdHistorySize = 5;

  @Column(name = "pwd_max_age_days", nullable = false)
  @lombok.Builder.Default
  private int pwdMaxAgeDays = 180;

  @Column(name = "lock_pwd_minutes", nullable = false)
  @lombok.Builder.Default
  private int lockPwdMinutes = 15;

  @Column(name = "lock_mfa_minutes", nullable = false)
  @lombok.Builder.Default
  private int lockMfaMinutes = 15;

  @Column(name = "require_mfa", nullable = false)
  @lombok.Builder.Default
  private boolean requireMfa = false;

  @Column(name = "contact_email", length = 255)
  private String contactEmail;

  @CreationTimestamp
  @Column(name = "created_at", updatable = false, nullable = false)
  private Instant createdAt;

  @UpdateTimestamp
  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;
}
