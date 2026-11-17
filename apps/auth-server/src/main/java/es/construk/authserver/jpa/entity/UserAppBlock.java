package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

/** Persona bloqueada solo en una aplicación (P2.15); la cuenta global sigue activa. */
@Entity
@Table(name = "oidc_user_app_block")
@Getter
@Setter
@NoArgsConstructor
public class UserAppBlock {
  @EmbeddedId private UserAppKey id;

  @Column(name = "blocked_at", nullable = false)
  private Instant blockedAt = Instant.now();

  @Column(name = "blocked_by", nullable = false, length = 160)
  private String blockedBy;
}
