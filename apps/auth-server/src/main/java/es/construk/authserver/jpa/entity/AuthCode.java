package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(
    name = "oidc_auth_code",
    indexes = {
      @Index(name = "ix_authcode_client", columnList = "client_id"),
      @Index(name = "ix_authcode_user", columnList = "user_id"),
      @Index(name = "ix_authcode_expires", columnList = "expires_at"),
    })
@Getter
@Setter
@NoArgsConstructor
public class AuthCode {

  @Id
  @Column(name = "code", length = 128, nullable = false, updatable = false)
  private String code; // generado por app (secreto aleatorio)

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "user_id", nullable = false)
  private User user;

  @Column(name = "security_epoch", nullable = false)
  private long securityEpoch;

  @Column(name = "consent_id", length = 36)
  private String consentId;

  @Column(name = "redirect_uri", length = 512, nullable = false)
  private String redirectUri;

  // scopes solicitados, separados por espacios
  @Column(name = "scopes", length = 512, nullable = false)
  private String scopes;

  @Column(name = "code_challenge", length = 255, nullable = false)
  private String codeChallenge;

  @Column(name = "code_challenge_method", length = 10, nullable = false)
  private String codeChallengeMethod; // S256|plain

  @Column(name = "nonce", length = 128, nullable = false)
  private String nonce;

  @Column(name = "state", length = 128, nullable = false)
  private String state;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "used", nullable = false)
  private boolean used = false;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  @Column(name = "authenticated_at")
  private Instant authenticatedAt;

  @Column(name = "authentication_methods", length = 128)
  private String authenticationMethods;

  @Column(name = "resource", length = 255)
  private String resource;

  @Column(name = "claims_request", length = 2048)
  private String claimsRequest;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "binding_id")
  private OpClientBinding binding;

  // Retain the association after redemption so replay also revokes rotated descendants.
  @OneToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "family_id", unique = true)
  private TokenFamily family;

  @Embedded private FactorProof factorProof;
}
