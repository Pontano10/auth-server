package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.util.HashSet;
import java.util.Set;
import lombok.*;

@Entity
@Table(
    name = "oidc_endpoint_policy",
    uniqueConstraints = {
      @UniqueConstraint(
          name = "ux_policy",
          columnNames = {"aud_id", "http_method", "path_pattern"})
    })
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class EndpointPolicy {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  /** FK a oidc_aud.id */
  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(
      name = "aud_id",
      nullable = false,
      foreignKey = @ForeignKey(name = "oidc_endpoint_policy_ibfk_1"))
  private Audience audience; // 👈 cambia a Aud / OidcAud si tu entidad se llama distinto

  @Enumerated(EnumType.STRING)
  @Column(name = "http_method", nullable = false, length = 10)
  private HttpMethodPolicy httpMethod;

  @Column(name = "path_pattern", nullable = false, length = 255)
  private String pathPattern;

  @Column(name = "description", length = 512)
  private String description;

  @Column(name = "enabled", nullable = false)
  @Builder.Default
  private boolean enabled = true;

  @OneToMany(mappedBy = "endpointPolicy", orphanRemoval = false)
  @Builder.Default
  private Set<RolePermission> rolePermissions = new HashSet<>();
}
