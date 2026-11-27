package es.construk.authserver.jpa.entity;

import es.construk.authserver.jpa.entity.client.ClientAuthMethod;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientPostLogoutRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.data.internal.SubjectType;
import jakarta.persistence.*;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity
@Table(name = "oidc_client")
@NoArgsConstructor
@AllArgsConstructor
@Getter
@Setter
public class Client {
  @Id
  @Column(name = "client_id", length = 100, nullable = false, updatable = false)
  private String clientId;

  @Column(name = "client_secret_hash")
  private String clientSecretHash;

  @Column(name = "token_endpoint_auth_method", length = 32, nullable = false)
  private String tokenEndpointAuthMethod;

  @Column(name = "token_endpoint_auth_signing_alg", length = 16)
  private String tokenEndpointAuthSigningAlg = "RS256";

  /** OIDC id_token_signed_response_alg; issuance never silently substitutes another value. */
  @Column(name = "id_token_signed_response_alg", length = 16, nullable = false)
  private String idTokenSignedResponseAlg = "RS256";

  @Column(name = "client_jwks", columnDefinition = "text")
  private String clientJwks;

  @Column(name = "require_pkce", nullable = false)
  private boolean requirePkce;

  @Column(name = "confidential", nullable = false)
  private boolean confidential = false;

  @Column(name = "backchannel_logout_uri", length = 512)
  private String backchannelLogoutUri;

  @Column(name = "backchannel_logout_session_required", nullable = false)
  private boolean backchannelLogoutSessionRequired;

  @Column(name = "access_token_ttl", nullable = false)
  private long accessTokenTtl = 900;

  @Column(name = "id_token_ttl", nullable = false)
  private long idTokenTtl = 900;

  @Column(name = "refresh_token_ttl", nullable = false)
  private long refreshTokenTtl = 2592000;

  /**
   * true: las duraciones salen del perfil de sesión heredado; false: de las tres columnas
   * anteriores («Personalizado», como los clientes anteriores a los perfiles).
   */
  @Column(name = "token_lifetimes_inherited", nullable = false)
  private boolean tokenLifetimesInherited;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "app_id")
  private App app;

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientRedirectUri> redirectUris = new ArrayList<>();

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientPostLogoutRedirectUri> postLogoutRedirectUris = new ArrayList<>();

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientScope> allowedScopes = new ArrayList<>();

  @ElementCollection
  @CollectionTable(
      name = "oidc_client_claim",
      joinColumns = @JoinColumn(name = "client_id", referencedColumnName = "client_id"))
  @Column(name = "claim", length = 64, nullable = false)
  private Set<String> allowedClaims = new LinkedHashSet<>();

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientGrantType> allowedGrantTypes = new ArrayList<>();

  @Column(name = "require_mfa", nullable = false)
  private boolean requireMfa = false;

  /** Own client of this installation: consent is recorded without showing the screen. */
  @Column(name = "first_party", nullable = false)
  private boolean firstParty = false;

  /**
   * RFC 9449 {@code dpop_bound_access_tokens}: every token request must carry a DPoP proof and
   * the tokens are bound to that key. Off by default (bearer tokens, previous behaviour).
   */
  @Column(name = "dpop_bound_access_tokens", nullable = false)
  private boolean dpopBoundAccessTokens = false;

  /**
   * RFC 9126 {@code require_pushed_authorization_requests} (ASVS 10.4.13): the client may only
   * start {@code /authorize} with a {@code request_uri} obtained from PAR.
   */
  @Column(name = "require_pushed_authorization_requests", nullable = false)
  private boolean requirePushedAuthorizationRequests = false;

  /** Multigrupo (P2.22): how the client works with the person's groups. ALL keeps the old way. */
  @Enumerated(EnumType.STRING)
  @Column(name = "group_mode", length = 16, nullable = false)
  private GroupMode groupMode = GroupMode.ALL;

  @Column(name = "mfa_method", length = 20) // "EMAIL_CODE", "COORDINATE_CARD", etc.
  private String mfaMethod;

  @Enumerated(EnumType.STRING)
  @Column(name = "access_token_format", length = 16, nullable = false)
  private es.construk.authserver.data.internal.AccessTokenFormat accessTokenFormat =
      es.construk.authserver.data.internal.AccessTokenFormat.INHERIT;

  @Enumerated(EnumType.STRING)
  @Column(name = "subject_type", length = 16, nullable = false)
  private SubjectType subjectType = SubjectType.PUBLIC;

  @Column(name = "sector_identifier_uri", length = 512)
  private String sectorIdentifierUri;

  /** Locks the public/pairwise identity contract after the first user token is issued. */
  @Column(name = "subject_identifier_issued", nullable = false)
  private boolean subjectIdentifierIssued;

  /** Once administrators manage audiences, an empty assignment set means explicitly none. */
  @Column(name = "audience_policy_configured", nullable = false)
  private boolean audiencePolicyConfigured;

  public Client(String clientId) {
    this.clientId = clientId;
  }

  @PrePersist
  @PreUpdate
  void defaultTokenEndpointAuthentication() {
    if (tokenEndpointAuthMethod == null) {
      tokenEndpointAuthMethod =
          (confidential ? ClientAuthMethod.CLIENT_SECRET_BASIC : ClientAuthMethod.NONE).value();
    }
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (o == null || getClass() != o.getClass()) return false;
    Client client = (Client) o;
    return this.clientId != null && this.clientId.equals(client.clientId);
  }

  @Override
  public int hashCode() {
    if (clientId != null) return clientId.hashCode();
    return 31;
  }
}
