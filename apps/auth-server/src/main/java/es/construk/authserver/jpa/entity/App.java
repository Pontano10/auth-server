package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.util.ArrayList;
import java.util.List;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@Entity
@Table(name = "oidc_app")
// Lazy references (Role.app, attribute definitions…) load in batches, not one query per app (P2.28).
@org.hibernate.annotations.BatchSize(size = 50)
public class App {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(length = 64, nullable = false, unique = true)
  private String code;

  @Column(length = 128, nullable = false)
  private String name;

  private String description;

  @Enumerated(EnumType.STRING)
  @Column(name = "access_token_format", length = 16, nullable = false)
  private es.construk.authserver.data.internal.AccessTokenFormat accessTokenFormat =
      es.construk.authserver.data.internal.AccessTokenFormat.INHERIT;

  /** Login branding (P2.2); all optional. The logo is a validated data: URI. */
  @Column(name = "branding_title", length = 80)
  private String brandingTitle;

  @Column(name = "branding_color", length = 7)
  private String brandingColor;

  @Column(name = "branding_message", length = 280)
  private String brandingMessage;

  @Column(name = "branding_logo", columnDefinition = "TEXT")
  private String brandingLogo;

  /** Default language of the hosted pages for this app ("es" or "en"); null keeps Spanish. */
  @Column(name = "branding_lang", length = 2)
  private String brandingLang;

  /** Per-language login texts (P2.2); each one, when set, replaces the title or message above. */
  @Column(name = "branding_title_es", length = 80)
  private String brandingTitleEs;

  @Column(name = "branding_title_en", length = 80)
  private String brandingTitleEn;

  @Column(name = "branding_message_es", length = 280)
  private String brandingMessageEs;

  @Column(name = "branding_message_en", length = 280)
  private String brandingMessageEn;

  /** Light and dark colours of the login pages as validated JSON ({@code AppBranding.palette}). */
  @Column(name = "branding_palette", columnDefinition = "TEXT")
  private String brandingPalette;

  /** Text of the login pages' footer, e.g. "© 2026 Acme"; null keeps the default. */
  @Column(name = "branding_footer", length = 80)
  private String brandingFooter;

  @OneToMany(mappedBy = "app", fetch = FetchType.LAZY)
  private List<Role> roles = new ArrayList<>();
}
