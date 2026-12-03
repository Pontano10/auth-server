package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.OnDelete;
import org.hibernate.annotations.OnDeleteAction;

/**
 * P2.30: the login brand of one entity inside an app (for example, one club of AFORIA). The login
 * picks it by the host of the transaction's redirect URI, which was already checked exactly.
 */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_app_brand",
    uniqueConstraints =
        @UniqueConstraint(name = "uq_app_brand_slug", columnNames = {"app_id", "slug"}))
public class AppBrand {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "app_id", nullable = false)
  @OnDelete(action = OnDeleteAction.CASCADE)
  private App app;

  @Column(name = "slug", length = 64, nullable = false)
  private String slug;

  /** Validated JSON: title, color, message, logo, texts, palette and footer. */
  @Column(name = "branding", columnDefinition = "TEXT", nullable = false)
  private String branding;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();

  @OneToMany(mappedBy = "brand", cascade = CascadeType.ALL, orphanRemoval = true)
  private List<AppBrandHost> hosts = new ArrayList<>();
}
