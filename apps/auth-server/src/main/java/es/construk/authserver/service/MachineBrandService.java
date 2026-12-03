package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.AppBrand;
import es.construk.authserver.jpa.entity.AppBrandHost;
import es.construk.authserver.jpa.repository.AppBrandHostRepository;
import es.construk.authserver.jpa.repository.AppBrandRepository;
import es.construk.authserver.jpa.repository.AppRepository;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * P2.30 (AFORIA AF-2): several login brands inside one app, one per entity, registered by the app's
 * machine client. The login never takes a brand from a parameter: it uses the host of the
 * transaction's redirect URI, which the authorization request already matched exactly against the
 * client, and only among the brands of that client's own app. With no brands the login shows the
 * app brand exactly as before.
 */
@Service
@Transactional
public class MachineBrandService {
  public static final int MAX_HOSTS = 10;
  private static final Pattern SLUG = Pattern.compile("[a-z0-9][a-z0-9-]{0,63}");
  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {};

  public record BrandRequest(
      List<String> hosts,
      String title,
      String color,
      String message,
      String logo,
      Map<String, AppBranding.Texts> texts,
      Map<String, Map<String, String>> palette,
      String footer) {}

  public record BrandView(String slug, List<String> hosts, Map<String, Object> branding) {}

  private final AppRepository apps;
  private final AppBrandRepository brands;
  private final AppBrandHostRepository hosts;
  private final AuditLogService audit;
  private final int maxPerApp;

  public MachineBrandService(
      AppRepository apps,
      AppBrandRepository brands,
      AppBrandHostRepository hosts,
      AuditLogService audit,
      @Value("${oidc.machine-brands-per-app:1000}") int maxPerApp) {
    this.apps = apps;
    this.brands = brands;
    this.hosts = hosts;
    this.audit = audit;
    this.maxPerApp = Math.max(1, Math.min(maxPerApp, 10_000));
  }

  @Transactional(readOnly = true)
  public List<BrandView> list(String appCode) {
    App app = apps.findByCode(appCode).orElseThrow(MachineBrandService::notFound);
    return brands.findByAppIdOrderBySlug(app.getId()).stream().map(MachineBrandService::view).toList();
  }

  /** Creates or replaces the brand; the hosts are the full list. Re-sending the same is a no-op. */
  public BrandView put(String appCode, String slug, BrandRequest request) {
    String key = slug(slug);
    if (request == null) throw unprocessable("invalid_branding");
    List<String> wanted = hostList(request.hosts());
    String branding = JSON.writeValueAsString(validated(request));
    App app = apps.findByCodeForUpdate(appCode).orElseThrow(MachineBrandService::notFound);
    AppBrand brand = brands.findByAppIdAndSlug(app.getId(), key).orElse(null);
    if (brand == null) {
      if (brands.countByAppId(app.getId()) >= maxPerApp)
        throw new ResponseStatusException(HttpStatus.CONFLICT, "too_many_brands");
      brand = new AppBrand();
      brand.setApp(app);
      brand.setSlug(key);
    }
    for (String host : wanted) {
      Optional<AppBrandHost> taken = hosts.findByAppIdAndHost(app.getId(), host);
      if (taken.isPresent() && (brand.getId() == null || !brand.getId().equals(taken.get().getBrand().getId())))
        throw new ResponseStatusException(HttpStatus.CONFLICT, "host_in_use");
    }
    List<String> current = brand.getHosts().stream().map(AppBrandHost::getHost).toList();
    if (brand.getId() != null && branding.equals(brand.getBranding()) && Set.copyOf(current).equals(Set.copyOf(wanted)))
      return view(brand);
    // Only the difference: deleting and re-inserting the same host would break the unique key.
    brand.getHosts().removeIf(h -> !wanted.contains(h.getHost()));
    for (String host : wanted) {
      if (current.contains(host)) continue;
      AppBrandHost entry = new AppBrandHost();
      entry.setBrand(brand);
      entry.setAppId(app.getId());
      entry.setHost(host);
      brand.getHosts().add(entry);
    }
    brand.setBranding(branding);
    brand.setUpdatedAt(Instant.now());
    brand = brands.saveAndFlush(brand);
    audit.record("MACHINE_PUT_BRAND", "APP_BRAND", appCode + "/" + key, appCode, String.join(",", wanted));
    return view(brand);
  }

  /** Idempotent: deleting a brand that is not there gives the same answer. */
  public void delete(String appCode, String slug) {
    String key = slug(slug);
    App app = apps.findByCodeForUpdate(appCode).orElseThrow(MachineBrandService::notFound);
    brands
        .findByAppIdAndSlug(app.getId(), key)
        .ifPresent(
            brand -> {
              brands.delete(brand);
              audit.record("MACHINE_DELETE_BRAND", "APP_BRAND", appCode + "/" + key, appCode, null);
            });
  }

  /**
   * The entity brand the login of {@code app} shows for a redirect URI, or empty. The URI is the
   * transaction's own, already validated; a host that names no brand of this app gives nothing.
   */
  @Transactional(readOnly = true)
  public Map<String, Object> forRedirect(App app, String redirectUri) {
    if (app == null || app.getId() == null || redirectUri == null) return Map.of();
    String host;
    try {
      host = URI.create(redirectUri).getHost();
    } catch (IllegalArgumentException ex) {
      return Map.of();
    }
    if (host == null) return Map.of();
    return hosts
        .findByAppIdAndHost(app.getId(), host)
        .map(h -> stored(h.getBrand().getBranding()))
        .orElse(Map.of());
  }

  /**
   * Lays an entity brand over the app brand. A brand that sets any text replaces the app's texts
   * (so a per-language app title cannot hide the entity title), and one that sets a colour or a
   * palette replaces the app palette (whose accent would hide the entity colour).
   */
  public static Map<String, Object> overlay(Map<String, Object> appView, Map<String, Object> brand) {
    if (brand.isEmpty()) return appView;
    Map<String, Object> out = new LinkedHashMap<>(appView);
    if (brand.containsKey("title") || brand.containsKey("message") || brand.containsKey("texts"))
      out.remove("texts");
    if (brand.containsKey("color") || brand.containsKey("palette")) out.remove("palette");
    out.putAll(brand);
    return out;
  }

  private static Map<String, Object> validated(BrandRequest r) {
    try {
      var v = AppBranding.validate(new AppBranding.Values(r.title(), r.color(), r.message(), r.logo()));
      var texts = AppBranding.validateTexts(r.texts());
      var palette = AppBranding.validatePalette(r.palette());
      String footer = AppBranding.footer(r.footer());
      Map<String, Object> out = new TreeMap<>();
      if (v.title() != null) out.put("title", v.title());
      if (v.color() != null) out.put("color", v.color());
      if (v.message() != null) out.put("message", v.message());
      if (v.logo() != null) out.put("logo", v.logo());
      if (!texts.isEmpty()) {
        Map<String, Map<String, String>> t = new TreeMap<>();
        texts.forEach(
            (lang, one) -> {
              Map<String, String> m = new TreeMap<>();
              if (one.title() != null) m.put("title", one.title());
              if (one.message() != null) m.put("message", one.message());
              t.put(lang, m);
            });
        out.put("texts", t);
      }
      if (!palette.isEmpty()) out.put("palette", palette);
      if (footer != null) out.put("footer", footer);
      return out;
    } catch (ResponseStatusException ex) {
      throw unprocessable("invalid_branding");
    }
  }

  private static Map<String, Object> stored(String raw) {
    if (raw == null || raw.isBlank()) return Map.of();
    try {
      return JSON.readValue(raw, MAP);
    } catch (JacksonException ex) {
      return Map.of();
    }
  }

  private static BrandView view(AppBrand brand) {
    return new BrandView(
        brand.getSlug(),
        brand.getHosts().stream().map(AppBrandHost::getHost).sorted().toList(),
        stored(brand.getBranding()));
  }

  private static String slug(String value) {
    if (value == null || !SLUG.matcher(value).matches()) throw unprocessable("invalid_brand_slug");
    return value;
  }

  private static List<String> hostList(List<String> in) {
    if (in == null || in.isEmpty() || in.size() > MAX_HOSTS) throw unprocessable("invalid_brand_host");
    Set<String> out = new LinkedHashSet<>();
    for (String host : in) {
      String h = host == null ? null : host.trim();
      if (!MachineClientRedirectService.dnsHost(h)) throw unprocessable("invalid_brand_host");
      out.add(h);
    }
    return new ArrayList<>(out);
  }

  private static ResponseStatusException unprocessable(String code) {
    return new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, code);
  }

  private static ResponseStatusException notFound() {
    return new ResponseStatusException(HttpStatus.NOT_FOUND, "app_not_found");
  }
}
