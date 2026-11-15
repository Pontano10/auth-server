package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/**
 * The value of one custom attribute for every user of one client of the attribute's app. It applies
 * when neither the user nor the active group has a value. Only the app's administrators set it.
 */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_client_attribute",
    uniqueConstraints =
        @UniqueConstraint(name = "uq_client_attribute", columnNames = {"client_id", "def_id"}))
public class ClientAttribute {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "client_id", length = 100, nullable = false)
  private String clientId;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "def_id", nullable = false)
  private AttributeDef def;

  @Column(name = "attr_value", length = 256, nullable = false)
  private String value;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
