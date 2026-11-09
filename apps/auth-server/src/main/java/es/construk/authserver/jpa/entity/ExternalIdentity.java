package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** Links the subject an external provider asserts to a local account. */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_external_identity",
    uniqueConstraints =
        @UniqueConstraint(
            name = "ux_external_identity",
            columnNames = {"idp_slug", "subject"}),
    indexes = @Index(name = "ix_external_identity_user", columnList = "user_id"))
public class ExternalIdentity {
  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "idp_slug", length = 40, nullable = false)
  private String idpSlug;

  @Column(length = 255, nullable = false)
  private String subject;

  @Column(name = "user_id", length = 64, nullable = false)
  private String userId;

  @Column(name = "linked_at", nullable = false)
  private Instant linkedAt = Instant.now();

  @Column(name = "last_login_at")
  private Instant lastLoginAt;
}
