package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.EmailMfaOverride;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.EmailMfaOverrideRepository;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Superadministrator switches of the mailed code as second factor per application or client
 * (ASVS 6.3.6). The client value wins over its application, which wins over the global default
 * ({@code emailMfaEnabled}); unlike the e-mail login, a scope may also turn it back on.
 */
@Service
@RequiredArgsConstructor
public class AdminEmailMfaService {
  public record Override(String scope, String code, boolean enabled) {}

  private final EmailMfaOverrideRepository overrides;
  private final AppRepository apps;
  private final ClientRepository clients;
  private final AuditLogService audit;
  private final es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository global;

  /** Effective value for one sign-in: client &gt; application &gt; global default. */
  @Transactional(readOnly = true)
  public boolean allowedFor(String clientId) {
    var client = clients.findById(clientId).orElse(null);
    if (client != null) {
      var own = overrides.findById(key("client", clientId));
      if (own.isPresent()) return own.get().isEnabled();
      if (client.getApp() != null) {
        var app = overrides.findById(key("app", client.getApp().getCode()));
        if (app.isPresent()) return app.get().isEnabled();
      }
    }
    return global.findById((short) 1).map(g -> g.isEmailMfaEnabled()).orElse(true);
  }

  public static String key(String scope, String code) {
    return scope.toLowerCase(java.util.Locale.ROOT) + ":" + code;
  }

  @Transactional(readOnly = true)
  public List<Override> list() {
    return overrides.findAll().stream()
        .map(
            o -> {
              int cut = o.getScopeKey().indexOf(':');
              return new Override(
                  o.getScopeKey().substring(0, cut), o.getScopeKey().substring(cut + 1), o.isEnabled());
            })
        .sorted(Comparator.comparing(Override::scope).thenComparing(Override::code))
        .toList();
  }

  @Transactional
  public Override upsert(Override in) {
    String key = checked(in.scope(), in.code());
    var row = overrides.findById(key).orElseGet(EmailMfaOverride::new);
    row.setScopeKey(key);
    row.setEnabled(in.enabled());
    row.setUpdatedAt(Instant.now());
    overrides.save(row);
    audit.record("EMAIL_MFA_SCOPE_SET", "EMAIL_MFA", key, null, "enabled=" + in.enabled());
    return new Override(in.scope().toLowerCase(java.util.Locale.ROOT), in.code(), in.enabled());
  }

  /** Applies one switch of a configuration import; returns CREAR, ACTUALIZAR or SIN_CAMBIOS. */
  @Transactional
  public String importConfig(Override in) {
    String key = checked(in.scope(), in.code());
    var current = overrides.findById(key);
    if (current.isPresent() && current.get().isEnabled() == in.enabled()) return "SIN_CAMBIOS";
    upsert(in);
    return current.isPresent() ? "ACTUALIZAR" : "CREAR";
  }

  @Transactional
  public void delete(String scope, String code) {
    String key = checked(scope, code);
    if (!overrides.existsById(key)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    overrides.deleteById(key);
    audit.record("EMAIL_MFA_SCOPE_CLEARED", "EMAIL_MFA", key, null, null);
  }

  private String checked(String scope, String code) {
    if (scope == null || code == null || code.isBlank() || code.length() > 100)
      throw bad("Ámbito no válido");
    boolean known =
        switch (scope.toLowerCase(java.util.Locale.ROOT)) {
          case "app" -> apps.findByCode(code).isPresent();
          case "client" -> clients.existsById(code);
          default -> throw bad("El ámbito debe ser app o client");
        };
    if (!known) throw bad("Desconocido: " + code);
    return key(scope, code);
  }

  private static ResponseStatusException bad(String message) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
  }
}
