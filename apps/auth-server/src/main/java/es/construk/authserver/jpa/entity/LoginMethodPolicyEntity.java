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
 * Sign-in methods of one scope: {@code global}, {@code app:CODE} or {@code client:ID}. Every column
 * may be empty, which means "inherit": client &gt; application &gt; global. The e-mail code keeps
 * its own switch (global policy and {@code oidc_email_login_override}) and an external provider is
 * on for the applications listed in {@code oidc_idp_app}, so a rollback keeps working.
 */
@Entity
@Table(name = "oidc_login_method_policy")
@Getter
@Setter
@NoArgsConstructor
public class LoginMethodPolicyEntity {
  @Id
  @Column(name = "scope_key", length = 140)
  private String scopeKey;

  /** Comma-separated method ids this scope turns on. */
  @Column(name = "methods_on", length = 2000)
  private String methodsOn;

  /** Comma-separated method ids this scope turns off. */
  @Column(name = "methods_off", length = 2000)
  private String methodsOff;

  /** The method the login page shows first; empty inherits. */
  @Column(name = "default_method", length = 60)
  private String defaultMethod;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();
}
