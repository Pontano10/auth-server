package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

/** AR-8: un acceso de la cuenta borrada, copiado al borrarla, con IP, navegador y sesión. */
@Entity
@Table(name = "oidc_erased_account_access")
@Getter
@Setter
@NoArgsConstructor
public class ErasedAccountAccess {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "erased_id", nullable = false, length = 36)
  private String erasedId;

  @Column(name = "at", nullable = false)
  private Instant at;

  /** SIGN_IN (inicio completo, con sid) o STEP (paso de contraseña o segundo factor). */
  @Column(nullable = false, length = 16)
  private String source;

  @Column(length = 16)
  private String kind;

  @Column(nullable = false)
  private boolean success;

  @Column(length = 64)
  private String reason;

  @Column(name = "client_id", length = 128)
  private String clientId;

  @Column(name = "app_code", length = 64)
  private String appCode;

  @Column(name = "ip_address", length = 45)
  private String ipAddress;

  @Column(name = "user_agent", length = 256)
  private String userAgent;

  @Column(length = 36)
  private String sid;
}
