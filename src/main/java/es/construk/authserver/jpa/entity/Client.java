package es.construk.authserver.jpa.entity;

import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientPostLogoutRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientScope;
import jakarta.persistence.*;
import java.util.ArrayList;
import java.util.List;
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

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "app_id")
  private App app;

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientRedirectUri> redirectUris = new ArrayList<>();

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientPostLogoutRedirectUri> postLogoutRedirectUris = new ArrayList<>();

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientScope> allowedScopes = new ArrayList<>();

  @OneToMany(mappedBy = "client", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<ClientGrantType> allowedGrantTypes = new ArrayList<>();

  @Column(name = "require_mfa", nullable = false)
  private boolean requireMfa = false;

  @Column(name = "mfa_method", length = 20) // "EMAIL_CODE", "COORDINATE_CARD", etc.
  private String mfaMethod;

  @Enumerated(EnumType.STRING)
  @Column(name = "access_token_format", length = 16, nullable = false)
  private es.construk.authserver.data.internal.AccessTokenFormat accessTokenFormat =
      es.construk.authserver.data.internal.AccessTokenFormat.INHERIT;

  public Client(String clientId) {
    this.clientId = clientId;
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
