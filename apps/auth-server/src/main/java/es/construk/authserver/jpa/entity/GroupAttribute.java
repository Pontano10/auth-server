package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** The value of one custom attribute for a whole group. Only the app's administrators set it. */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_group_attribute",
    uniqueConstraints = @UniqueConstraint(name = "uq_group_attribute", columnNames = {"group_id", "def_id"}))
public class GroupAttribute {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "group_id", nullable = false)
  private Long groupId;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "def_id", nullable = false)
  private AttributeDef def;

  @Column(name = "attr_value", length = 256, nullable = false)
  private String value;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
