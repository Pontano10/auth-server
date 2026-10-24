package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.Setter;

@Entity
@Table(
    name = "oidc_op_client_binding",
    uniqueConstraints =
        @UniqueConstraint(
            name = "ux_op_binding_session_client",
            columnNames = {"op_session_id", "client_id"}),
    indexes = @Index(name = "ix_op_binding_client", columnList = "client_id"))
@Getter
@Setter
public class OpClientBinding extends RevocableEntity {
  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "op_session_id", nullable = false)
  private OpSession session;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "client_id", nullable = false)
  private Client client;

  @Column(name = "last_used_at", nullable = false)
  private Instant lastUsedAt = Instant.now();
}
