package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(name = "oidc_token", indexes = @Index(name = "ix_token_family", columnList = "family_id"))
@Getter
@Setter
@NoArgsConstructor
public class Token {

  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private String id;

  @Column(name = "access_token", length = 512, nullable = false, unique = true)
  private String accessToken; // SHA-256 digest of the issued opaque or JWT access token

  @Column(name = "id_token", columnDefinition = "TEXT")
  private String idToken; // JWT firmado; opcional persistir

  @Column(name = "refresh_token", length = 512, unique = true)
  private String refreshToken; // SHA-256 digest of the opaque refresh credential

  @Column(name = "refresh_expires_at")
  private Instant refreshExpiresAt; // vida del refresh

  @Column(name = "parent_refresh_id")
  private String parentRefreshId; // encadenar rotaciones

  @Column(name = "replaced_by_refresh_id")
  private String replacedByRefreshId;

  @Column(name = "reuse_detected", nullable = false)
  private boolean reuseDetected = false;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "user_id", nullable = false)
  private User user;

  @Column(name = "scopes", length = 512, nullable = false)
  private String scopes;

  @Column(name = "audience", length = 255)
  private String audience; // si usas JWT de acceso para APIs

  @Column(name = "token_type", length = 20, nullable = false)
  private String tokenType = "Bearer";

  /** RFC 9449: SHA-256 thumbprint of the client's DPoP key when the token is bound to it. */
  @Column(name = "dpop_jkt", length = 64)
  private String dpopJkt;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "revoked", nullable = false)
  private boolean revoked = false;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "family_id", nullable = false)
  private TokenFamily family;

  public String getFamilyId() {
    return family == null ? null : family.getId();
  }

  @Enumerated(EnumType.STRING)
  @Column(name = "access_token_format", length = 16)
  private es.construk.authserver.data.internal.AccessTokenFormat accessTokenFormat;
}
