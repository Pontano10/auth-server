package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.IdentityProvider;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.IdentityProviderRepository;
import es.construk.authserver.security.SecretEnvelope;
import java.net.URI;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Superadministrator configuration of external OpenID Connect providers (P2.9). */
@Service
@RequiredArgsConstructor
public class AdminIdentityProviderService {
  public record Input(
      String name,
      String issuer,
      String clientId,
      String clientSecret,
      String scopes,
      Boolean enabled,
      Set<String> appCodes,
      Boolean trustedEmail,
      String autoDomains,
      Boolean trustedMfa) {
    public Input(
        String name,
        String issuer,
        String clientId,
        String clientSecret,
        String scopes,
        Boolean enabled,
        Set<String> appCodes,
        Boolean trustedEmail,
        String autoDomains) {
      this(name, issuer, clientId, clientSecret, scopes, enabled, appCodes, trustedEmail, autoDomains, null);
    }
  }

  /** The secret is never part of a view. */
  public record View(
      String slug,
      String name,
      String issuer,
      String clientId,
      String scopes,
      boolean enabled,
      Set<String> appCodes,
      String callbackUri,
      boolean trustedEmail,
      String autoDomains,
      String backchannelLogoutUri,
      boolean trustedMfa) {}

  private static final Pattern SLUG = Pattern.compile("[a-z0-9][a-z0-9-]{1,38}[a-z0-9]");
  private static final Pattern DOMAIN =
      // DNS labels of at most 63 characters: bounded backtracking (ASVS 1.3.12).
      Pattern.compile(
          "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+");
  private static final Pattern SCOPES = Pattern.compile("[A-Za-z0-9_:.-]+( [A-Za-z0-9_:.-]+)*");

  private final IdentityProviderRepository providers;
  private final LoginMethodPolicyService loginMethods;
  private final AppRepository apps;
  private final SecretEnvelope envelope;
  private final FederationService federation;
  private final AuditLogService audit;

  @Transactional(readOnly = true)
  public List<View> list() {
    return providers.findAll().stream()
        .sorted(java.util.Comparator.comparing(IdentityProvider::getSlug))
        .map(this::view)
        .toList();
  }

  @Transactional
  public View upsert(String slug, Input in) {
    if (slug == null || !SLUG.matcher(slug).matches()) throw bad("Identificador no válido");
    var idp = providers.findById(slug).orElse(null);
    boolean created = idp == null;
    if (created) {
      idp = new IdentityProvider();
      idp.setSlug(slug);
    }
    if (in.name() == null || in.name().isBlank() || in.name().length() > 100)
      throw bad("Nombre no válido");
    idp.setName(in.name().strip());
    String issuer = in.issuer() == null ? "" : in.issuer().strip();
    if (issuer.length() > 512 || !validIssuer(issuer)) throw bad("El emisor debe ser una URL https");
    if (!issuer.equals(idp.getIssuer())) federation.forget(idp.getIssuer());
    idp.setIssuer(issuer);
    if (in.clientId() == null || in.clientId().isBlank() || in.clientId().length() > 255)
      throw bad("client_id no válido");
    idp.setClientId(in.clientId().strip());
    if (in.clientSecret() != null && !in.clientSecret().isBlank()) {
      if (in.clientSecret().length() > 1024) throw bad("Secreto no válido");
      idp.setClientSecretEnc(envelope.seal(in.clientSecret(), FederationService.secretContext(slug)));
    } else if (created) {
      throw bad("Falta el secreto del cliente");
    }
    String scopes = in.scopes() == null || in.scopes().isBlank() ? "openid email" : in.scopes().strip();
    if (scopes.length() > 255
        || !SCOPES.matcher(scopes).matches()
        || !List.of(scopes.split(" ")).contains("openid")) throw bad("Los scopes deben incluir openid");
    idp.setScopes(scopes);
    var codes = new LinkedHashSet<String>();
    if (in.appCodes() != null)
      for (String code : in.appCodes()) {
        if (apps.findByCode(code).isEmpty()) throw bad("Aplicación desconocida: " + code);
        codes.add(code);
      }
    idp.getAppCodes().clear();
    idp.getAppCodes().addAll(codes);
    idp.setEnabled(Boolean.TRUE.equals(in.enabled()));
    idp.setTrustedEmail(Boolean.TRUE.equals(in.trustedEmail()));
    // «Fiarse del segundo factor del proveedor» was withdrawn: accepted for compatibility, never stored.
    idp.setTrustedMfa(false);
    var domains = new LinkedHashSet<String>();
    if (in.autoDomains() != null && !in.autoDomains().isBlank())
      for (String raw : in.autoDomains().split(",")) {
        String domain = raw.strip().toLowerCase(java.util.Locale.ROOT);
        // Length first: a long run of labels would recurse deep inside the expression (ASVS 1.3.12).
        if (domain.length() > 253 || !DOMAIN.matcher(domain).matches())
          throw bad("Dominio no válido: " + raw.strip().substring(0, Math.min(64, raw.strip().length())));
        domains.add(domain);
      }
    String joined = String.join(",", domains);
    if (joined.length() > 500) throw bad("Demasiados dominios");
    if (!domains.isEmpty() && !idp.isTrustedEmail())
      throw bad("El alta por dominio exige marcar el correo del proveedor como fiable");
    idp.setAutoDomains(joined);
    idp.setUpdatedAt(Instant.now());
    providers.save(idp);
    loginMethods.providerAppsChanged(slug, codes);
    audit.record(
        created ? "IDP_CREATED" : "IDP_UPDATED",
        "IDP",
        slug,
        null,
        "issuer="
            + issuer
            + " enabled="
            + idp.isEnabled()
            + " apps="
            + codes
            + " trustedEmail="
            + idp.isTrustedEmail()
            + " trustedMfa="
            + idp.isTrustedMfa()
            + " autoDomains="
            + joined);
    return view(idp);
  }

  @Transactional
  public void delete(String slug) {
    var idp = providers.findById(slug).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    federation.forget(idp.getIssuer());
    providers.delete(idp);
    loginMethods.providerDeleted(slug);
    audit.record("IDP_DELETED", "IDP", slug, null, null);
  }

  private View view(IdentityProvider p) {
    return new View(
        p.getSlug(),
        p.getName(),
        p.getIssuer(),
        p.getClientId(),
        p.getScopes(),
        p.isEnabled(),
        Set.copyOf(p.getAppCodes()),
        federation.callbackUri(),
        p.isTrustedEmail(),
        p.getAutoDomains(),
        federation.backchannelLogoutUri(p.getSlug()),
        p.isTrustedMfa());
  }

  private static boolean validIssuer(String value) {
    try {
      var uri = URI.create(value);
      return "https".equals(uri.getScheme())
          && uri.getHost() != null
          && uri.getRawQuery() == null
          && uri.getRawFragment() == null
          && uri.getRawUserInfo() == null;
    } catch (IllegalArgumentException ex) {
      return false;
    }
  }

  private static ResponseStatusException bad(String message) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
  }
}
