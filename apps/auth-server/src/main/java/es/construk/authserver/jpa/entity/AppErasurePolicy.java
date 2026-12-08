package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

/**
 * AR-8: política de borrado de una aplicación. Sin fila, o con los valores por defecto, el borrado
 * de una cuenta es el de siempre: no se conserva nada y «Eliminar mi cuenta» borra.
 */
@Entity
@Table(name = "oidc_app_erasure_policy")
@Getter
@Setter
@NoArgsConstructor
public class AppErasurePolicy {
  public static final String ERASE = "ERASE";
  public static final String REQUEST = "REQUEST";

  @Id
  @Column(name = "app_id")
  private Long appId;

  @Column(name = "keep_trail", nullable = false)
  private boolean keepTrail;

  /** Días que se conserva el rastro; null = el plazo global. */
  @Column(name = "trail_days")
  private Integer trailDays;

  @Column(name = "self_erase_mode", nullable = false, length = 16)
  private String selfEraseMode = ERASE;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
