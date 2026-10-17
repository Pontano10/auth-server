package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

@Entity
@Table(
    name = "identity_outbox",
    uniqueConstraints = @UniqueConstraint(name = "ux_outbox_event_key", columnNames = "event_key"),
    indexes = @Index(name = "ix_outbox_due", columnList = "status,available_at,lease_until"))
@Getter
@Setter
public class OutboxEvent {
  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  @Column(length = 36)
  private String id;

  @Column(name = "event_key", nullable = false, length = 160)
  private String eventKey;

  @Column(name = "event_type", nullable = false, length = 64)
  private String eventType;

  @Lob
  @Column(nullable = false, columnDefinition = "LONGTEXT")
  private String payload;

  @Column(name = "erase_on_completion", nullable = false)
  private boolean eraseOnCompletion;

  @Column(nullable = false, length = 16)
  private String status = "PENDING";

  @Column(nullable = false)
  private int attempts;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  @Column(name = "available_at", nullable = false)
  private Instant availableAt = Instant.now();

  @Column(name = "lease_until")
  private Instant leaseUntil;

  @Column(name = "lease_token", length = 36)
  private String leaseToken;

  @Column(name = "completed_at")
  private Instant completedAt;

  @Column(name = "last_error", length = 64)
  private String lastError;
}
