package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** A custom attribute an application defines for its users, such as "department" or "employee_number". */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_attribute_def",
    uniqueConstraints = @UniqueConstraint(name = "uq_attribute_def_app_key", columnNames = {"app_id", "attr_key"}))
public class AttributeDef {
  public enum Type {
    STRING,
    NUMBER,
    BOOLEAN
  }

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "app_id", nullable = false)
  private App app;

  @Column(name = "attr_key", length = 40, nullable = false)
  private String key;

  @Column(length = 80, nullable = false)
  private String label;

  @Enumerated(EnumType.STRING)
  @Column(name = "value_type", length = 10, nullable = false)
  private Type type = Type.STRING;

  /** The value every user gets when no user, active group or client value applies; null: none. */
  @Column(name = "default_value", length = 256)
  private String defaultValue;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();
}
