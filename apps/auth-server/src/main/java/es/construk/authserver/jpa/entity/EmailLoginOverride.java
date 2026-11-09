package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** Switch of the e-mail login for one scope: {@code app:CODE} or {@code client:ID}. */
@Entity
@Table(name = "oidc_email_login_override")
@Getter
@Setter
@NoArgsConstructor
public class EmailLoginOverride {
  @Id
  @Column(name = "scope_key", length = 120)
  private String scopeKey;

  @Column(name = "enabled", nullable = false)
  private boolean enabled;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
