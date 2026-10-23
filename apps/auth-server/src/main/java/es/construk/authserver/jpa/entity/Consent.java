package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(
    name = "oidc_consent",
    uniqueConstraints =
        @UniqueConstraint(
            name = "ux_consent_user_client",
            columnNames = {"user_id", "client_id"}))
@Getter
@Setter
@NoArgsConstructor
public class Consent {

  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private String id;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "user_id", nullable = false)
  private User user;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @Column(name = "scopes", length = 512, nullable = false)
  private String scopes; // último consentimiento otorgado

  /** Destination-qualified optional OIDC claims the user granted to this client. */
  @Column(name = "claims", length = 512)
  private String claims;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();
}
