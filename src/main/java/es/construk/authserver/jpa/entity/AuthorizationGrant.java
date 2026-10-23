package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

@Entity
@Table(
    name = "oidc_authorization_grant",
    indexes = {
      @Index(name = "ix_grant_user_client", columnList = "user_id,client_id"),
      @Index(name = "ix_grant_binding", columnList = "binding_id"),
      @Index(name = "ix_grant_expiry", columnList = "expires_at")
    })
@Getter
@Setter
public class AuthorizationGrant extends RevocableEntity {
  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "user_id", nullable = false)
  private User user;

  @Column(name = "security_epoch", nullable = false)
  private long securityEpoch;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "binding_id")
  private OpClientBinding binding;

  @Column(length = 512, nullable = false)
  private String scopes;

  @Column(length = 255)
  private String audience;

  @Column(name = "claims_request", length = 2048)
  private String claimsRequest;

  @Column(name = "authenticated_at")
  private Instant authenticatedAt;

  @Column(name = "authentication_methods", length = 128)
  private String authenticationMethods;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Embedded private FactorProof factorProof;
}
