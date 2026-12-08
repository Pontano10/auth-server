package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.io.Serializable;
import java.time.Instant;
import lombok.*;

/** AR-8: una aplicación que conserva la cuenta borrada y hasta cuándo. */
@Entity
@Table(name = "oidc_erased_account_app")
@Getter
@Setter
@NoArgsConstructor
public class ErasedAccountApp {
  @EmbeddedId private Key id;

  @Column(name = "keep_until", nullable = false)
  private Instant keepUntil;

  @Embeddable
  @Getter
  @Setter
  @NoArgsConstructor
  @AllArgsConstructor
  @EqualsAndHashCode
  public static class Key implements Serializable {
    @Column(name = "erased_id", length = 36, nullable = false)
    private String erasedId;

    @Column(name = "app_code", length = 64, nullable = false)
    private String appCode;
  }
}
