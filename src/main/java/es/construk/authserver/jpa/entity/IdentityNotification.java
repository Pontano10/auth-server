package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** Eligibility metadata only; addresses and message content are encrypted in the outbox. */
@Entity
@Table(name = "identity_notification")
@Getter
@Setter
public class IdentityNotification {
  @Id
  @Column(length = 64)
  private String id;

  @Column(nullable = false, length = 32)
  private String purpose;

  @Column(name = "user_id", nullable = false, length = 64)
  private String userId;

  @Column(name = "client_id")
  private String clientId;

  @Column(name = "recipient_digest", nullable = false, length = 64)
  private String recipientDigest;

  @Column(name = "credential_digest", length = 64)
  private String credentialDigest;

  @Column(name = "security_epoch", nullable = false)
  private long securityEpoch;

  @Column(name = "email_version")
  private Long emailVersion;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "consumed_at")
  private Instant consumedAt;

  @Column(name = "cancelled_at")
  private Instant cancelledAt;

  @Column(nullable = false)
  private int attempts;
}
