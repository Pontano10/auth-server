package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

/** AR-8: «Eliminar mi cuenta» de una cuenta de trabajo, como petición a su aplicación. */
@Entity
@Table(name = "oidc_erasure_request")
@Getter
@Setter
@NoArgsConstructor
public class ErasureRequest {
  public static final String PENDING = "PENDING";
  public static final String DONE = "DONE";
  public static final String CANCELLED = "CANCELLED";

  @Id
  @Column(length = 36)
  private String id;

  @Column(name = "user_id", nullable = false, length = 64)
  private String userId;

  @Column(name = "app_code", nullable = false, length = 64)
  private String appCode;

  @Column(nullable = false, length = 16)
  private String status;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "resolved_at")
  private Instant resolvedAt;

  @Column(name = "resolved_by", length = 128)
  private String resolvedBy;

  @Column(length = 500)
  private String note;
}
