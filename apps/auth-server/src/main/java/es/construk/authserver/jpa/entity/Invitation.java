package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** An invitation to create an account. Only the hash of the secret in the link is stored. */
@Getter
@Setter
@Entity
@Table(name = "oidc_invitation")
public class Invitation {
  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "secret_hash", length = 64, nullable = false)
  private String secretHash;

  @Column(length = 254, nullable = false)
  private String email;

  @Column(name = "username", length = 64)
  private String username;

  @Column(name = "display_name", length = 100)
  private String displayName;

  @Column(name = "app_code", length = 64)
  private String appCode;

  @Column(name = "role_name", length = 64)
  private String roleName;

  @Column(name = "invited_by", length = 64, nullable = false)
  private String invitedBy;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "accepted_at")
  private Instant acceptedAt;

  @Column(name = "accepted_user_id", length = 64)
  private String acceptedUserId;

  @Column(name = "revoked_at")
  private Instant revokedAt;

  public boolean pending(Instant now) {
    return acceptedAt == null && revokedAt == null && expiresAt.isAfter(now);
  }
}
