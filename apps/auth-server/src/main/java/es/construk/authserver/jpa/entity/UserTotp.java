package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(name = "oidc_user_totp")
@Getter
@Setter
@NoArgsConstructor
public class UserTotp {
  @Id
  @Column(name = "user_id", length = 64)
  private String userId;

  /** Sealed with the server key; never returned after enrollment. */
  @Column(name = "secret", nullable = false, length = 512)
  private String secret;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "confirmed_at")
  private Instant confirmedAt;

  /** Last accepted time step; a code can be used once. */
  @Column(name = "last_step", nullable = false)
  private long lastStep;

  @Column(name = "failed_confirmations", nullable = false)
  private int failedConfirmations;
}
