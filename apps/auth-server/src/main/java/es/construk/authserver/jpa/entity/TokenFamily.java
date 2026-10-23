package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

@Entity
@Table(
    name = "oidc_token_family",
    uniqueConstraints = @UniqueConstraint(name = "ux_family_grant", columnNames = "grant_id"),
    indexes = {@Index(name = "ix_family_expiry", columnList = "expires_at")})
@Getter
@Setter
public class TokenFamily extends RevocableEntity {
  @OneToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "grant_id", nullable = false)
  private AuthorizationGrant grant;

  @Column(name = "last_used_at", nullable = false)
  private Instant lastUsedAt;

  @Column(name = "refresh_expires_at")
  private Instant refreshExpiresAt;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "reuse_detected", nullable = false)
  private boolean reuseDetected;
}
