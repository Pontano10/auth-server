package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

/** Ajustes propios de un cliente; un campo nulo hereda el valor de la aplicación. */
@Entity
@Table(name = "oidc_client_security_policy")
@Getter
@Setter
@NoArgsConstructor
public class ClientSecurityPolicyEntity {
  @Id
  @Column(name = "client_id", length = 100)
  private String clientId;

  @Column(name = "max_pwd_attempts")
  private Integer maxPwdAttempts;

  @Column(name = "max_mfa_attempts")
  private Integer maxMfaAttempts;

  @Column(name = "pwd_max_age_days")
  private Integer pwdMaxAgeDays;

  @Column(name = "lock_pwd_minutes")
  private Integer lockPwdMinutes;

  @Column(name = "lock_mfa_minutes")
  private Integer lockMfaMinutes;

  @Column(name = "require_mfa")
  private Boolean requireMfa;

  @CreationTimestamp
  @Column(name = "created_at", updatable = false, nullable = false)
  private Instant createdAt;

  @UpdateTimestamp
  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;
}
