package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.AppSelfRegistration;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AppSelfRegistrationRepository;
import es.construk.authserver.jpa.repository.RoleRepository;
import java.net.URI;
import java.time.Instant;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Configuración del registro abierto por aplicación (P2.13): apagado por defecto. */
@Service
@RequiredArgsConstructor
public class AdminSelfRegistrationService {
  private static final Pattern TERMS_VERSION = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

  public record View(boolean enabled, String defaultRole, String termsVersion, String termsUrl) {}

  private final AppRepository apps;
  private final AppSelfRegistrationRepository configs;
  private final RoleRepository roles;
  private final AuditLogService audit;

  @Transactional(readOnly = true)
  public View get(String appCode) {
    var app = app(appCode);
    return configs.findById(app.getId()).map(c -> view(c, appCode)).orElse(new View(false, null, null, null));
  }

  /** Activar exige un rol por defecto de la propia aplicación; los roles globales no valen. */
  @Transactional
  public View configure(
      String appCode, boolean enabled, String defaultRole, String termsVersion, String termsUrl) {
    var app = app(appCode);
    String roleName = blank(defaultRole);
    Long roleId = null;
    if (roleName != null) {
      roleId =
          roles.findByAppCode(appCode).stream()
              .filter(r -> r.getName().equals(roleName))
              .findFirst()
              .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_role"))
              .getId();
    }
    if (enabled && roleId == null)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "El rol por defecto es obligatorio");
    String version = blank(termsVersion);
    String url = blank(termsUrl);
    if (version != null && !TERMS_VERSION.matcher(version).matches())
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_terms_version");
    if (url != null) {
      if (version == null || url.length() > 500)
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_terms_url");
      try {
        var parsed = URI.create(url);
        if (!"https".equals(parsed.getScheme()) || parsed.getHost() == null || parsed.getUserInfo() != null)
          throw new IllegalArgumentException();
      } catch (IllegalArgumentException ex) {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_terms_url");
      }
    }
    var config = configs.findById(app.getId()).orElseGet(AppSelfRegistration::new);
    config.setAppId(app.getId());
    config.setEnabled(enabled);
    config.setDefaultRoleId(roleId);
    config.setTermsVersion(version);
    config.setTermsUrl(url);
    config.setUpdatedAt(Instant.now());
    configs.save(config);
    audit.record(
        "CONFIGURE_APP_SELF_REGISTRATION", "APP", appCode, appCode, "enabled=" + enabled + ",role=" + roleName);
    return view(config, appCode);
  }

  private View view(AppSelfRegistration c, String appCode) {
    String role =
        c.getDefaultRoleId() == null
            ? null
            : roles.findByAppCode(appCode).stream()
                .filter(r -> r.getId().equals(c.getDefaultRoleId()))
                .map(r -> r.getName())
                .findFirst()
                .orElse(null);
    return new View(c.isEnabled(), role, c.getTermsVersion(), c.getTermsUrl());
  }

  private es.construk.authserver.jpa.entity.App app(String code) {
    return apps.findByCode(code)
        .filter(a -> !"GLOBAL".equals(a.getCode()))
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Aplicación no encontrada"));
  }

  private static String blank(String v) {
    return v == null || v.isBlank() ? null : v.strip();
  }
}
