package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(
        name = "oidc_aud",
        uniqueConstraints = {
                @UniqueConstraint(name = "aud", columnNames = "aud")
        }
)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Audience {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * FK a oidc_app.id
     */
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(
            name = "app_id",
            nullable = false,
            foreignKey = @ForeignKey(name = "oidc_aud_ibfk_1")
    )
    private App app;   // 👈 pon aquí el nombre real de tu entidad de aplicación

    /**
     * Valor lógico de la audience, ej: "test-api"
     */
    @Column(name = "aud", nullable = false, length = 255)
    private String aud;

    @Column(name = "description", length = 255)
    private String description;
}
