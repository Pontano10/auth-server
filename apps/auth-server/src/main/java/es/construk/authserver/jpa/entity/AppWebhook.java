package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

/** Webhook de eventos de usuario de una aplicación (P2.14). Los secretos se guardan sellados. */
@Entity
@Table(name = "oidc_app_webhook")
@Getter
@Setter
public class AppWebhook {
  @Id
  @Column(name = "app_id")
  private Long appId;

  @Column(nullable = false)
  private boolean enabled;

  @Column(length = 500)
  private String url;

  @Column(name = "secret_current", columnDefinition = "TEXT")
  private String secretCurrent;

  @Column(name = "secret_previous", columnDefinition = "TEXT")
  private String secretPrevious;

  @Column(name = "previous_valid_until")
  private Instant previousValidUntil;

  @Column(name = "secret_rotated_at")
  private Instant secretRotatedAt;

  /** P2.27: también avisa de cambios de roles (catálogo, roles de personas y de grupos). */
  @Column(name = "role_events", nullable = false)
  private boolean roleEvents;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
