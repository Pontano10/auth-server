package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** Registro abierto de una aplicación (P2.13). Sin fila = apagado. */
@Entity
@Table(name = "oidc_app_self_registration")
@Getter
@Setter
public class AppSelfRegistration {
  @Id
  @Column(name = "app_id")
  private Long appId;

  @Column(nullable = false)
  private boolean enabled;

  @Column(name = "default_role_id")
  private Long defaultRoleId;

  @Column(name = "terms_version", length = 64)
  private String termsVersion;

  @Column(name = "terms_url", length = 500)
  private String termsUrl;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
