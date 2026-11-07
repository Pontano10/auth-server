package es.construk.authserver.controller;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.service.AppBranding;
import es.construk.authserver.service.AuditLogService;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** P2.2: per-app login branding. Read publicly (only for the app of the running login flow). */
@RestController
@RequiredArgsConstructor
public class AppBrandingController {
  private final AppRepository apps;
  private final ClientRepository clients;
  private final AuditLogService audit;

  public record BrandingBody(String title, String color, String message, String logo, String lang) {
    public BrandingBody(String title, String color, String message, String logo) {
      this(title, color, message, logo, null);
    }
  }

  /** What the login page may show: only the app of the caller's own login transaction. */
  @GetMapping("/login/branding")
  @Transactional(readOnly = true)
  public Map<String, String> loginBranding(HttpServletRequest request) {
    var flow = PreAuthContext.get(request);
    if (flow == null) return Map.of();
    return clients
        .findById(flow.getClientId())
        .map(c -> c.getApp())
        .map(AppBrandingController::publicView)
        .orElse(Map.of());
  }

  @GetMapping("/admin/superadmin/apps/{code}/branding")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  @Transactional(readOnly = true)
  public Map<String, String> get(@PathVariable String code) {
    return publicView(find(code));
  }

  @PutMapping("/admin/superadmin/apps/{code}/branding")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  @Transactional
  public Map<String, String> put(@PathVariable String code, @RequestBody BrandingBody body) {
    App app = find(code);
    var v = AppBranding.validate(new AppBranding.Values(body.title(), body.color(), body.message(), body.logo()));
    app.setBrandingTitle(v.title());
    app.setBrandingColor(v.color());
    app.setBrandingMessage(v.message());
    app.setBrandingLogo(v.logo());
    app.setBrandingLang(AppBranding.lang(body.lang()));
    apps.save(app);
    audit.record("UPDATE_APP_BRANDING", "APP", code, code, null);
    return publicView(app);
  }

  private App find(String code) {
    return apps.findByCode(code).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
  }

  static Map<String, String> publicView(App app) {
    Map<String, String> view = new LinkedHashMap<>();
    if (app.getBrandingTitle() != null) view.put("title", app.getBrandingTitle());
    if (app.getBrandingColor() != null) view.put("color", app.getBrandingColor());
    if (app.getBrandingMessage() != null) view.put("message", app.getBrandingMessage());
    if (app.getBrandingLogo() != null) view.put("logo", app.getBrandingLogo());
    if (app.getBrandingLang() != null) view.put("lang", app.getBrandingLang());
    return view;
  }
}
