package es.construk.authserver.jpa.entity.client;

import es.construk.authserver.jpa.entity.Client;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity
@Table(name = "oidc_client_post_logout_uri")
@Getter
@Setter
@NoArgsConstructor
public class ClientPostLogoutRedirectUri {

  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private String id;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @Column(name = "uri", length = 512, nullable = false)
  private String uri;
}
