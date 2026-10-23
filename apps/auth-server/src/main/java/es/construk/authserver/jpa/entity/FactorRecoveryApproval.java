package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(name = "oidc_factor_recovery_approval")
@Getter
@Setter
@NoArgsConstructor
public class FactorRecoveryApproval {
  @Id
  @Column(name = "user_id", length = 64)
  private String userId;

  @Column(name = "request_id", nullable = false, length = 36)
  private String requestId;

  @Column(name = "requester_id", nullable = false, length = 64)
  private String requesterId;

  @Column(name = "requester_epoch", nullable = false)
  private long requesterEpoch;

  @Column(name = "target_epoch", nullable = false)
  private long targetEpoch;

  @Column(name = "evidence_reference", nullable = false, length = 120)
  private String evidenceReference;

  @Column(name = "replacement_email", length = 255)
  private String replacementEmail;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "consumed_at")
  private Instant consumedAt;
}
