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
 * Whether the mailed code may serve as second factor in one scope: {@code app:CODE} or
 * {@code client:ID} (ASVS 6.3.6). The client value wins over its application, which wins over the
 * global default.
 */
@Entity
@Table(name = "oidc_email_mfa_override")
@Getter
@Setter
@NoArgsConstructor
public class EmailMfaOverride {
  @Id
  @Column(name = "scope_key", length = 120)
  private String scopeKey;

  @Column(name = "enabled", nullable = false)
  private boolean enabled;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
