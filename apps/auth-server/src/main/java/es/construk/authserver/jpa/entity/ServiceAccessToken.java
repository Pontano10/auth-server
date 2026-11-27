package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** Persisted access credential for a machine principal, independent from user grant families. */
@Entity
@Table(
    name = "oidc_service_access_token",
    indexes = {
      @Index(name = "ix_service_token_client", columnList = "client_id"),
      @Index(name = "ix_service_token_expiry", columnList = "expires_at")
    })
@Getter
@Setter
@NoArgsConstructor
public class ServiceAccessToken extends RevocableEntity {
  @Column(name = "access_token", length = 512, nullable = false, unique = true)
  private String accessToken;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @Column(name = "scopes", length = 512, nullable = false)
  private String scopes;

  @Column(name = "audience", length = 255, nullable = false)
  private String audience;

  @Column(name = "token_type", length = 20, nullable = false)
  private String tokenType = "Bearer";

  /** RFC 9449: SHA-256 thumbprint of the client's DPoP key when the token is bound to it. */
  @Column(name = "dpop_jkt", length = 64)
  private String dpopJkt;

  @Column(name = "expires_at", nullable = false)
  private java.time.Instant expiresAt;

  @jakarta.persistence.Enumerated(jakarta.persistence.EnumType.STRING)
  @Column(name = "access_token_format", length = 16, nullable = false)
  private es.construk.authserver.data.internal.AccessTokenFormat accessTokenFormat;
}
