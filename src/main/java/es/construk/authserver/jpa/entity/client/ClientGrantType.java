package es.construk.authserver.jpa.entity.client;

import es.construk.authserver.jpa.entity.Client;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity
@Table(name = "oidc_client_grant")
@Getter
@Setter
@NoArgsConstructor
public class ClientGrantType {

  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private String id;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @Column(name = "grant_type", length = 50, nullable = false)
  private String grantType; // authorization_code, refresh_token or client_credentials
}
