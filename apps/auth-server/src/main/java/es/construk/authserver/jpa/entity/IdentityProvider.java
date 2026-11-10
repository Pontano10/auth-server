package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Set;
import lombok.Getter;
import lombok.Setter;

/** An external OpenID Connect provider users can sign in with (P2.9). */
@Getter
@Setter
@Entity
@Table(name = "oidc_idp")
public class IdentityProvider {
  @Id
  @Column(length = 40)
  private String slug;

  @Column(length = 100, nullable = false)
  private String name;

  @Column(length = 512, nullable = false)
  private String issuer;

  @Column(name = "client_id", length = 255, nullable = false)
  private String clientId;

  /** Sealed with {@code SecretEnvelope}; never returned by the API. */
  @Column(name = "client_secret_enc", nullable = false, columnDefinition = "text")
  private String clientSecretEnc;

  @Column(length = 255, nullable = false)
  private String scopes = "openid email";

  @Column(nullable = false)
  private boolean enabled;

  /** Its verified e-mail may be matched to an existing local account. */
  @Column(name = "trusted_email", nullable = false)
  private boolean trustedEmail;

  /** Its {@code amr} may carry {@code mfa}: that then counts as the second factor of a sign-in. */
  @Column(name = "trusted_mfa", nullable = false)
  private boolean trustedMfa;

  /** Comma-separated e-mail domains for which an account is created on first sign-in. */
  @Column(name = "auto_domains", length = 500, nullable = false)
  private String autoDomains = "";

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt = Instant.now();

  @ElementCollection(fetch = FetchType.EAGER)
  @CollectionTable(name = "oidc_idp_app", joinColumns = @JoinColumn(name = "idp_slug"))
  @Column(name = "app_code", length = 64)
  private Set<String> appCodes = new LinkedHashSet<>();
}
