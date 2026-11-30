package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Set;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.BatchSize;

/**
 * A group of users (a company, a team). Its members inherit the roles given to the group, and the
 * group carries attributes that tokens expose to client apps (for example which database schema
 * serves the group). The {@code slug} never changes: client apps key their data on it.
 */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_group",
    uniqueConstraints = @UniqueConstraint(name = "uq_group_slug", columnNames = "slug"))
public class UserGroup {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(length = 40, nullable = false)
  private String slug;

  @Column(length = 80, nullable = false)
  private String name;

  @Column(nullable = false)
  private boolean enabled = true;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  /** P2.23: the app whose machine client may manage this group; null = people only. */
  @Column(name = "owner_app_id")
  private Long ownerAppId;

  // Lists of groups read these collections in batches, not one query per group (P2.24).
  @BatchSize(size = 50)
  @ElementCollection(fetch = FetchType.LAZY)
  @CollectionTable(name = "oidc_group_member", joinColumns = @JoinColumn(name = "group_id"))
  @Column(name = "user_id", length = 64, nullable = false)
  private Set<String> members = new LinkedHashSet<>();

  @BatchSize(size = 50)
  @ElementCollection(fetch = FetchType.LAZY)
  @CollectionTable(name = "oidc_group_admin", joinColumns = @JoinColumn(name = "group_id"))
  @Column(name = "user_id", length = 64, nullable = false)
  private Set<String> admins = new LinkedHashSet<>();

  @BatchSize(size = 50)
  @ManyToMany(fetch = FetchType.LAZY)
  @JoinTable(
      name = "oidc_group_role",
      joinColumns = @JoinColumn(name = "group_id"),
      inverseJoinColumns = @JoinColumn(name = "role_id"))
  private Set<Role> roles = new LinkedHashSet<>();
}
