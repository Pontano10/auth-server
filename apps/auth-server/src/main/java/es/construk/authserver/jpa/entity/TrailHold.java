package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

/**
 * AR-8: retención por incidente. Mientras no se libere, la retención no borra el rastro de la
 * persona (o el de los hechos entre {@code factsFrom} y {@code factsUntil}).
 */
@Entity
@Table(name = "oidc_trail_hold")
@Getter
@Setter
@NoArgsConstructor
public class TrailHold {
  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "user_id", nullable = false, length = 64)
  private String userId;

  /** Null = global (solo superadministración). */
  @Column(name = "app_code", length = 64)
  private String appCode;

  @Column(nullable = false, length = 500)
  private String reason;

  @Column(name = "facts_from")
  private Instant factsFrom;

  @Column(name = "facts_until")
  private Instant factsUntil;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "created_by", nullable = false, length = 128)
  private String createdBy;

  @Column(name = "released_at")
  private Instant releasedAt;

  @Column(name = "released_by", length = 128)
  private String releasedBy;

  @Column(name = "release_reason", length = 500)
  private String releaseReason;
}
