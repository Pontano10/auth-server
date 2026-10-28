package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** Profile photo, kept apart from the text fields so listing a profile never loads the image. */
@Entity
@Table(name = "oidc_user_photo")
@Getter
@Setter
@NoArgsConstructor
public class UserPhoto {

  @Id
  @Column(name = "user_id", length = 64)
  private String userId;

  @Column(name = "content_type", nullable = false, length = 32)
  private String contentType;

  @JdbcTypeCode(SqlTypes.VARBINARY)
  @Column(name = "data", nullable = false)
  private byte[] data;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();

  public UserPhoto(String userId) {
    this.userId = userId;
  }
}
