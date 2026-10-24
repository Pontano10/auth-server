package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

@Entity
@Table(name = "oidc_coordinate_card_meta")
@Getter
@Setter
@NoArgsConstructor
public class CoordinateCardMeta {

    @Id
    @Column(name = "user_id", length = 64, nullable = false)
    private String userId;

    @Column(name = "active_version", nullable = false)
    private int activeVersion;

    @Column(name = "row_count", nullable = false)
    private int rows;

    @Column(name = "col_count", nullable = false)
    private int cols;

    @Column(name = "row_labels", nullable = false, length = 32)
    private String rowLabels;

    @Column(name = "col_start", nullable = false)
    private int colStart;

    @Column(name = "value_length", nullable = false)
    private int valueLength;

    @Column(name = "alphabet", nullable = false, length = 128)
    private String alphabet;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    @Column(name = "last_rotated_at")
    private Instant lastRotatedAt;

    @Column(name = "last_rotated_by", length = 64)
    private String lastRotatedBy;
}
