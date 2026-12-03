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
  private final es.construk.authserver.service.MachineBrandService entityBrands;

  public record BrandingBody(
      String title,
      String color,
      String message,
      String logo,
      String lang,
      Map<String, AppBranding.Texts> texts,
      Map<String, Map<String, String>> palette,
      String footer) {
    public BrandingBody(
        String title,
        String color,
        String message,
        String logo,
        String lang,
        Map<String, AppBranding.Texts> texts) {
      this(title, color, message, logo, lang, texts, null, null);
    }

    public BrandingBody(String title, String color, String message, String logo, String lang) {
      this(title, color, message, logo, lang, null);
    }

    public BrandingBody(String title, String color, String message, String logo) {
      this(title, color, message, logo, null, null);
    }
  }

  /** What the login page may show: only the app of the caller's own login transaction. */
  @GetMapping("/login/branding")
  @Transactional(readOnly = true)
  public Map<String, Object> loginBranding(HttpServletRequest request) {
    var flow = PreAuthContext.get(request);
    if (flow == null) return Map.of();
    // P2.30: the entity brand comes from the transaction's own, already validated redirect URI.
    String redirectUri = flow.getReq().getRedirectUri();
    return clients
        .findById(flow.getClientId())
        .map(c -> c.getApp())
        .map(
            app ->
                es.construk.authserver.service.MachineBrandService.overlay(
                    publicView(app), entityBrands.forRedirect(app, redirectUri)))
        .orElse(Map.of());
  }

  /** What the sign-out pages may show: the app of the client an id_token_hint proved. */
  @GetMapping("/logout/branding")
  @Transactional(readOnly = true)
  public Map<String, Object> logoutBranding(HttpServletRequest request) {
    var session = request.getSession(false);
    if (session == null || !(session.getAttribute(LogoutController.BRAND_CLIENT) instanceof String id))
      return Map.of();
    return clients
        .findById(id)
        .map(c -> c.getApp())
        .map(AppBrandingController::publicView)
        .orElse(Map.of());
  }

  @GetMapping("/admin/superadmin/apps/{code}/branding")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  @Transactional(readOnly = true)
  public Map<String, Object> get(@PathVariable String code) {
    return publicView(find(code));
  }

  @PutMapping("/admin/superadmin/apps/{code}/branding")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  @Transactional
  public Map<String, Object> put(@PathVariable String code, @RequestBody BrandingBody body) {
    App app = find(code);
    var v = AppBranding.validate(new AppBranding.Values(body.title(), body.color(), body.message(), body.logo()));
    String lang = AppBranding.lang(body.lang());
    var texts = body.texts() == null ? null : AppBranding.validateTexts(body.texts());
    // Absent palette or footer (an older caller) leaves them as they are; {} or "" clears them.
    var palette = body.palette() == null ? null : AppBranding.validatePalette(body.palette());
    String footer = body.footer() == null ? null : AppBranding.footer(body.footer());
    app.setBrandingTitle(v.title());
    app.setBrandingColor(v.color());
    app.setBrandingMessage(v.message());
    app.setBrandingLogo(v.logo());
    app.setBrandingLang(lang);
    // Absent texts (an older caller) leave them as they are; {} clears them.
    if (texts != null) AppBranding.storeTexts(app, texts);
    if (palette != null) AppBranding.storePalette(app, palette);
    if (body.footer() != null) app.setBrandingFooter(footer);
    apps.save(app);
    audit.record("UPDATE_APP_BRANDING", "APP", code, code, null);
    return publicView(app);
  }

  private App find(String code) {
    return apps.findByCode(code).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
  }

  public static Map<String, Object> publicView(App app) {
    Map<String, Object> view = new LinkedHashMap<>();
    if (app.getBrandingTitle() != null) view.put("title", app.getBrandingTitle());
    if (app.getBrandingColor() != null) view.put("color", app.getBrandingColor());
    if (app.getBrandingMessage() != null) view.put("message", app.getBrandingMessage());
    if (app.getBrandingLogo() != null) view.put("logo", app.getBrandingLogo());
    if (app.getBrandingLang() != null) view.put("lang", app.getBrandingLang());
    var texts = AppBranding.texts(app);
    if (!texts.isEmpty()) {
      Map<String, Map<String, String>> out = new LinkedHashMap<>();
      texts.forEach(
          (lang, t) -> {
            Map<String, String> one = new LinkedHashMap<>();
            if (t.title() != null) one.put("title", t.title());
            if (t.message() != null) one.put("message", t.message());
            out.put(lang, one);
          });
      view.put("texts", out);
    }
    var palette = AppBranding.palette(app);
    if (!palette.isEmpty()) view.put("palette", palette);
    if (app.getBrandingFooter() != null) view.put("footer", app.getBrandingFooter());
    return view;
  }
}
