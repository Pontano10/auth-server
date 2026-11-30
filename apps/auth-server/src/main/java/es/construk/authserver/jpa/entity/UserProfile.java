package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Optional personal data a user chooses to share; every field may stay empty. Only the columns
 * that changed are written, so two editors of different fields (the portal and an app without
 * the {@code phone} scope) do not overwrite each other.
 */
@Entity
@org.hibernate.annotations.DynamicUpdate
@Table(name = "oidc_user_profile")
@Getter
@Setter
@NoArgsConstructor
public class UserProfile {

  @Id
  @Column(name = "user_id", length = 64)
  private String userId;

  @Column(name = "display_name", length = 100)
  private String displayName;

  @Column(name = "phone", length = 32)
  private String phone;

  @Column(name = "job_title", length = 100)
  private String jobTitle;

  @Column(name = "locale", length = 16)
  private String locale;

  @Column(name = "time_zone", length = 64)
  private String timeZone;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();

  public UserProfile(String userId) {
    this.userId = userId;
  }
}
