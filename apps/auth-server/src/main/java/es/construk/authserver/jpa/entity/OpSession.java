package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

@Entity
@Table(
    name = "oidc_op_session",
    indexes = {
      @Index(name = "ix_op_session_user_created", columnList = "user_id,created_at,id"),
      @Index(name = "ix_op_session_expiry", columnList = "expires_at")
    })
@Getter
@Setter
public class OpSession extends RevocableEntity {
  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "user_id", nullable = false)
  private User user;

  @Column(name = "security_epoch", nullable = false)
  private long securityEpoch;

  @Column(name = "authenticated_at", nullable = false)
  private Instant authenticatedAt;

  @Column(name = "authentication_methods", length = 128, nullable = false)
  private String authenticationMethods;

  @Column(name = "last_seen_at", nullable = false)
  private Instant lastSeenAt;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "absolute_expires_at", nullable = false)
  private Instant absoluteExpiresAt;

  @Column(name = "device_label", length = 64, nullable = false)
  private String deviceLabel = "Navegador";

  /** Name the person gives this session to recognise it (device, place...); optional. */
  @Column(name = "description", length = 80)
  private String description;

  @Embedded private FactorProof factorProof;
}
