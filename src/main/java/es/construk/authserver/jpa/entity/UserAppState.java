package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(name = "oidc_user_app_state")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class UserAppState {

  @EmbeddedId private UserAppKey id;

  @Column(name = "last_success_at")
  private Instant lastSuccessAt;

  @Column(name = "pwd_attempts", nullable = false)
  @lombok.Builder.Default
  private int pwdAttempts = 0;

  @Column(name = "mfa_attempts", nullable = false)
  @lombok.Builder.Default
  private int mfaAttempts = 0;

  @Column(name = "lock_pwd_until")
  private Instant lockPwdUntil;

  @Column(name = "lock_mfa_until")
  private Instant lockMfaUntil;
}
