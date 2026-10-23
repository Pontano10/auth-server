package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(
    name = "oidc_passkey_challenge",
    indexes = @Index(name = "ix_passkey_challenge_user", columnList = "user_id,expires_at"))
@Getter
@Setter
public class PasskeyChallenge {
  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "user_id", length = 64, nullable = false)
  private String userId;

  @Column(name = "op_session_id", length = 36, nullable = false)
  private String opSessionId;

  @Column(name = "browser_hash", length = 64, nullable = false)
  private String browserHash;

  @Column(name = "transaction_id", length = 36, nullable = false)
  private String transactionId;

  @Column(length = 16, nullable = false)
  private String purpose;

  @Column(length = 43, nullable = false)
  private String challenge;

  @Column(name = "security_epoch", nullable = false)
  private long securityEpoch;

  @Column(name = "primary_millis", nullable = false)
  private long primaryMillis;

  @Column(length = 64, nullable = false)
  private String policy;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(nullable = false)
  private int attempts;

  @Column(name = "consumed_at")
  private Instant consumedAt;

  @Column(length = 64)
  private String label;

  @Column(nullable = false)
  private boolean enforce;

  @Column(nullable = false)
  private boolean recovery;
}
