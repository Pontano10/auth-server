package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** Stable OP-only mapping from a local account and sector to its pairwise OIDC subject. */
@Entity
@Table(
    name = "oidc_pairwise_subject",
    uniqueConstraints = {
      @UniqueConstraint(
          name = "ux_pairwise_subject_user_sector",
          columnNames = {"user_id", "sector_identifier"}),
      @UniqueConstraint(
          name = "ux_pairwise_subject_value_sector",
          columnNames = {"sector_identifier", "subject"})
    })
@Getter
@Setter
@NoArgsConstructor
public class PairwiseSubject {
  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  @Column(name = "id", length = 36, nullable = false, updatable = false)
  private String id;

  @Column(name = "user_id", length = 64, nullable = false, updatable = false)
  private String userId;

  @Column(name = "sector_identifier", length = 253, nullable = false, updatable = false)
  private String sectorIdentifier;

  @Column(name = "subject", length = 64, nullable = false, updatable = false)
  private String subject;

  @Column(name = "created_at", nullable = false, updatable = false)
  private Instant createdAt = Instant.now();
}
