package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.OnDelete;
import org.hibernate.annotations.OnDeleteAction;

/** P2.30: a redirect host that selects an entity brand; unique inside its app. */
@Getter
@Setter
@Entity
@Table(
    name = "oidc_app_brand_host",
    uniqueConstraints =
        @UniqueConstraint(name = "uq_app_brand_host", columnNames = {"app_id", "host"}),
    indexes = @Index(name = "ix_app_brand_host_brand", columnList = "brand_id"))
public class AppBrandHost {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "brand_id", nullable = false)
  @OnDelete(action = OnDeleteAction.CASCADE)
  private AppBrand brand;

  /** Copy of the brand's app, so the database keeps a host unique per app. */
  @Column(name = "app_id", nullable = false)
  private Long appId;

  @Column(name = "host", length = 253, nullable = false)
  private String host;
}
