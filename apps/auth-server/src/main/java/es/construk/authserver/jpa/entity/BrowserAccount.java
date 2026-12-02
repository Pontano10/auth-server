package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * An account that signed in on one browser (Google-style account chooser). The browser is known
 * only by the digest of its random cookie; the row points at the latest OP session of that
 * account there, so the chooser can offer one-click access while that session is alive.
 */
@Entity
@Table(
    name = "oidc_browser_account",
    uniqueConstraints =
        @UniqueConstraint(
            name = "ux_browser_account_device_user",
            columnNames = {"device_hash", "user_id"}),
    indexes = @Index(name = "ix_browser_account_user", columnList = "user_id"))
@Getter
@Setter
@NoArgsConstructor
public class BrowserAccount {
  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  @Column(length = 36, nullable = false, updatable = false)
  private String id;

  @Column(name = "device_hash", length = 80, nullable = false, updatable = false)
  private String deviceHash;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "user_id", nullable = false, updatable = false)
  private User user;

  @Column(name = "op_session_id", length = 36)
  private String opSessionId;

  @Column(name = "created_at", nullable = false, updatable = false)
  private Instant createdAt = Instant.now();

  @Column(name = "last_used_at", nullable = false)
  private Instant lastUsedAt = Instant.now();
}
