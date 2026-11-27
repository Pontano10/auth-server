package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * One DPoP proof already accepted at the token endpoint (RFC 9449 §11.1). Shared in the database so
 * a proof cannot be replayed against another instance; rows expire with the proof window.
 */
@Entity
@Table(
    name = "oidc_dpop_proof_replay",
    indexes = @Index(name = "ix_dpop_proof_replay_expiry", columnList = "expires_at"))
@Getter
@Setter
@NoArgsConstructor
public class DpopProofReplay {
  @Id
  @Column(name = "id", length = 64)
  private String id;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;
}
