package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(
    name = "oidc_coordinate_card",
    uniqueConstraints =
        @UniqueConstraint(
            name = "uk_user_version_cell",
            columnNames = {"user_id", "version", "cell"}),
    indexes = {@Index(name = "ix_coord_user_version", columnList = "user_id,version")})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class CoordinateCell {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "user_id", nullable = false, length = 64)
  private String userId; // tu userId

  @Column(name = "version", nullable = false)
  @Builder.Default
  private int version = 1;

  @Column(nullable = false, length = 8)
  private String cell; // "A1", "B7", ...

  @Column(name = "value_hash", nullable = false, length = 120)
  private String valueHash; // Argon2id del valor real de esa casilla

  @Column(name = "created_at", nullable = false)
  @Builder.Default
  private Instant createdAt = Instant.now();
}
