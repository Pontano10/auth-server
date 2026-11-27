package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Ajuste de sesión de un nivel. {@code scopeId} es {@code global}, {@code app:<código>} o {@code
 * client:<client_id>}; un valor null hereda del nivel superior.
 */
@Entity
@Table(name = "oidc_session_security")
@Getter
@Setter
@NoArgsConstructor
public class SessionSecurityEntity {
  @Id
  @Column(name = "scope_id", length = 110, nullable = false)
  private String scopeId;

  @Column(name = "session_max_seconds")
  private Integer sessionMaxSeconds;

  @Column(name = "session_idle_seconds")
  private Integer sessionIdleSeconds;

  /** Sesión de la aplicación (refresco): 0 = igual que el inicio único. */
  @Column(name = "app_max_seconds")
  private Integer appMaxSeconds;

  @Column(name = "app_idle_seconds")
  private Integer appIdleSeconds;

  /** Token de acceso; el de identidad dura lo mismo. */
  @Column(name = "access_seconds")
  private Integer accessSeconds;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();

  public SessionSecurityEntity(String scopeId) {
    this.scopeId = scopeId;
  }
}
