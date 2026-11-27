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
 * Second-factor policy of one scope: {@code global}, {@code app:CODE}, {@code client:ID} or a role
 * ({@code role:superadmin}, {@code role:admin}, {@code role:app-admin}). Every column may be empty,
 * which means "inherit": client &gt; application &gt; global. Role rows only ever tighten.
 */
@Entity
@Table(name = "oidc_mfa_policy")
@Getter
@Setter
@NoArgsConstructor
public class MfaPolicyEntity {
  @Id
  @Column(name = "scope_key", length = 140)
  private String scopeKey;

  @Column(name = "require_mfa")
  private Boolean requireMfa;

  /** Comma-separated catalogue ids this scope turns on (overrides the parent). */
  @Column(name = "methods_on", length = 300)
  private String methodsOn;

  /** Comma-separated catalogue ids this scope turns off (overrides the parent). */
  @Column(name = "methods_off", length = 300)
  private String methodsOff;

  @Column(name = "min_level")
  private Integer minLevel;

  @Column(name = "factors")
  private Integer factors;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
