package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(name = "oidc_factor_recovery_code")
@Getter
@Setter
@NoArgsConstructor
public class FactorRecoveryCode {
  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "user_id", nullable = false, length = 64)
  private String userId;

  @Column(name = "batch_id", nullable = false, length = 36)
  private String batchId;

  @Column(nullable = false, length = 64)
  private String digest;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "consumed_at")
  private Instant consumedAt;
}
