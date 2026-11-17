package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** Solicitud de alta abierta: solo se guarda el hash del secreto del enlace (P2.13). */
@Entity
@Table(name = "oidc_registration_request")
@Getter
@Setter
public class RegistrationRequest {
  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "app_id", nullable = false)
  private Long appId;

  @Column(name = "email_hash", length = 64, nullable = false)
  private String emailHash;

  @Column(name = "email_sealed", columnDefinition = "TEXT")
  private String emailSealed;

  @Column(name = "secret_hash", length = 64, nullable = false)
  private String secretHash;

  @Column(name = "terms_version", length = 64)
  private String termsVersion;

  @Column(name = "terms_accepted_at")
  private Instant termsAcceptedAt;

  @Column(nullable = false)
  private int attempts;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "consumed_at")
  private Instant consumedAt;

  @Column(name = "revoked_at")
  private Instant revokedAt;

  @Column(name = "user_id", length = 64)
  private String userId;

  public boolean pending(Instant now) {
    return consumedAt == null && revokedAt == null && expiresAt.isAfter(now);
  }
}
