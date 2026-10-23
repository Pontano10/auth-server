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
@Table(name = "oidc_coordinate_card_policy")
@Getter
@Setter
@NoArgsConstructor
public class CoordinateCardPolicy {

    @Id
    @Column(name = "id", nullable = false)
    private Integer id;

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

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();
}
