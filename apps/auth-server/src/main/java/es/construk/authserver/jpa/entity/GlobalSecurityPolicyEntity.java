package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

@Entity
@Table(name = "oidc_global_security_policy")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class GlobalSecurityPolicyEntity {
  @Id private Short id;

  @Column(name = "max_pwd_attempts", nullable = false)
  @lombok.Builder.Default
  private int maxPwdAttempts = 5;

  @Column(name = "max_mfa_attempts", nullable = false)
  @lombok.Builder.Default
  private int maxMfaAttempts = 5;

  @Column(name = "pwd_history_size", nullable = false)
  @lombok.Builder.Default
  private int pwdHistorySize = 5;

  @Column(name = "pwd_max_age_days", nullable = false)
  @lombok.Builder.Default
  private int pwdMaxAgeDays = 180;

  @Column(name = "lock_pwd_minutes", nullable = false)
  @lombok.Builder.Default
  private int lockPwdMinutes = 15;

  @Column(name = "lock_mfa_minutes", nullable = false)
  @lombok.Builder.Default
  private int lockMfaMinutes = 15;

  /** Guardarraíles: tope que ninguna aplicación ni cliente puede rebasar. */
  @Column(name = "guard_attempts_min", nullable = false)
  @lombok.Builder.Default
  private int guardAttemptsMin = 1;

  @Column(name = "guard_attempts_max", nullable = false)
  @lombok.Builder.Default
  private int guardAttemptsMax = 100;

  @Column(name = "guard_lock_minutes_min", nullable = false)
  @lombok.Builder.Default
  private int guardLockMinutesMin = 0;

  @Column(name = "guard_lock_minutes_max", nullable = false)
  @lombok.Builder.Default
  private int guardLockMinutesMax = 10080;

  /** Caducidad máxima permitida en días; 0 = sin tope. */
  @Column(name = "guard_max_age_days_cap", nullable = false)
  @lombok.Builder.Default
  private int guardMaxAgeDaysCap = 0;

  /** Si es true, ninguna aplicación puede dejar de exigir MFA. */
  @Column(name = "guard_require_mfa", nullable = false)
  @lombok.Builder.Default
  private boolean guardRequireMfa = false;

  /** Login por código de correo (P2.6); lo activa un superadministrador. */
  @Column(name = "email_login_enabled", nullable = false)
  @lombok.Builder.Default
  private boolean emailLoginEnabled = false;

  /** ASVS 6.3.6: the mailed code may act as second factor (default for apps and clients). */
  @Column(name = "email_mfa_enabled", nullable = false)
  @lombok.Builder.Default
  private boolean emailMfaEnabled = true;

  @Column(name = "contact_email", length = 255)
  private String contactEmail;

  @Column(name = "pwd_min_length", nullable = false)
  @lombok.Builder.Default
  private int pwdMinLength = 12;

  @Column(name = "pwd_max_length", nullable = false)
  @lombok.Builder.Default
  private int pwdMaxLength = 128;

  @Column(name = "pwd_require_upper", nullable = false)
  @lombok.Builder.Default
  private boolean pwdRequireUpper = true;

  @Column(name = "pwd_require_lower", nullable = false)
  @lombok.Builder.Default
  private boolean pwdRequireLower = true;

  @Column(name = "pwd_require_digit", nullable = false)
  @lombok.Builder.Default
  private boolean pwdRequireDigit = true;

  @Column(name = "pwd_require_symbol", nullable = false)
  @lombok.Builder.Default
  private boolean pwdRequireSymbol = true;

  @Column(name = "pwd_allowed_symbols", nullable = false, length = 64)
  @lombok.Builder.Default
  private String pwdAllowedSymbols = "!@#$%^&*()-_=+[]{};:,.?/\\\\|";

  @CreationTimestamp
  @Column(name = "created_at", updatable = false, nullable = false)
  private Instant createdAt;

  @UpdateTimestamp
  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;
}
