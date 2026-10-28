package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** The value of one custom attribute for one user. Only administrators of the app set it. */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_user_attribute",
    uniqueConstraints = @UniqueConstraint(name = "uq_user_attribute", columnNames = {"user_id", "def_id"}))
public class UserAttribute {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "user_id", length = 64, nullable = false)
  private String userId;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "def_id", nullable = false)
  private AttributeDef def;

  @Column(name = "attr_value", length = 256, nullable = false)
  private String value;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
