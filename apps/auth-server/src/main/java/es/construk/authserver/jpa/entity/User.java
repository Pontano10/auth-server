package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

@Entity
@Table(name = "oidc_user")
@Getter
@Setter
@NoArgsConstructor
public class User {

  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  @Column(name = "user_id")
  private String userId;

  @Column(name = "username", nullable = false, unique = true)
  private String username;

  @Column(name = "password_hash", nullable = false)
  private String passwordHash;

  @Column(name = "password_changed_at", nullable = false)
  private Instant passwordChangedAt;

  @Column(name = "email", unique = true)
  private String email;

  @Column(name = "email_version", nullable = false)
  private long emailVersion;

  @Column(name = "verified_email_version")
  private Long verifiedEmailVersion;

  @Column(name = "email_verified_at")
  private Instant emailVerifiedAt;

  @Column(name = "email_verification_requested_at")
  private Instant emailVerificationRequestedAt;

  @Column(name = "email_verification_window_started_at")
  private Instant emailVerificationWindowStartedAt;

  @Column(name = "email_verification_request_count", nullable = false)
  private int emailVerificationRequestCount;

  @Column(name = "password_recovery_requested_at")
  private Instant passwordRecoveryRequestedAt;

  @Column(name = "password_recovery_window_started_at")
  private Instant passwordRecoveryWindowStartedAt;

  @Column(name = "password_recovery_request_count", nullable = false)
  private int passwordRecoveryRequestCount;

  @Column(name = "factor_recovery_issued_at")
  private Instant factorRecoveryIssuedAt;

  @Column(name = "factor_recovery_failures", nullable = false)
  private int factorRecoveryFailures;

  @Column(name = "factor_recovery_locked_until")
  private Instant factorRecoveryLockedUntil;

  /** Failures counted across every application; the per-app counters live in UserAppState. */
  @Column(name = "global_pwd_attempts", nullable = false)
  private int globalPwdAttempts;

  @Column(name = "global_mfa_attempts", nullable = false)
  private int globalMfaAttempts;

  @Column(name = "global_lock_pwd_until")
  private Instant globalLockPwdUntil;

  @Column(name = "global_lock_mfa_until")
  private Instant globalLockMfaUntil;

  /** Address identity changes invalidate proof, including a change away and back. */
  public void setEmail(String value) {
    if (java.util.Objects.equals(email, value)) return;
    emailVersion = Math.incrementExact(emailVersion);
    email = value;
    verifiedEmailVersion = null;
    emailVerifiedAt = null;
  }

  public boolean isEmailVerified() {
    return email != null
        && emailVerifiedAt != null
        && java.util.Objects.equals(verifiedEmailVersion, emailVersion);
  }

  @Column(name = "enabled")
  private boolean enabled = true;

  @Column(name = "security_epoch", nullable = false)
  private long securityEpoch;

  @Column(name = "security_epoch_changed_at")
  private Instant securityEpochChangedAt;

  @Column(name = "email_factor_enrolled", nullable = false)
  private boolean emailFactorEnrolled;

  @Column(name = "require_mfa", nullable = false)
  private boolean requireMfa = false;

  @Column(name = "mfa_method", length = 20) // "EMAIL_CODE", "COORDINATE_CARD", etc.
  private String mfaMethod;

  @Column(name = "passkey_handle", length = 43)
  private String passkeyHandle;

  @Column(name = "passkey_requested_at")
  private Instant passkeyRequestedAt;

  @CreationTimestamp
  @Column(name = "created_at", updatable = false, nullable = false)
  private Instant createdAt;

  @UpdateTimestamp
  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @OneToMany(mappedBy = "user", fetch = FetchType.LAZY)
  private List<UserRole> roles = new ArrayList<>();
}
