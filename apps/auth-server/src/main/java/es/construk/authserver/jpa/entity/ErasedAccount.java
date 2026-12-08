package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

/** AR-8: identificación mínima de una cuenta borrada, apartada y con acceso restringido. */
@Entity
@Table(name = "oidc_erased_account")
@Getter
@Setter
@NoArgsConstructor
public class ErasedAccount {
  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "user_id", nullable = false, length = 64, unique = true)
  private String userId;

  @Column(length = 255)
  private String username;

  @Column(name = "display_name", length = 100)
  private String displayName;

  @Column(name = "last_email", length = 320)
  private String lastEmail;

  @Column(nullable = false, length = 16)
  private String origin;

  @Column(name = "erased_by", length = 128)
  private String erasedBy;

  @Column(name = "erased_at", nullable = false)
  private Instant erasedAt;

  /** Copia global (solo superadministración); null = no la hay. */
  @Column(name = "keep_until")
  private Instant keepUntil;
}
