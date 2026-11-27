package es.construk.authserver.service;

import es.construk.authserver.bff.BffPortalAdminProperties;
import es.construk.authserver.config.PasskeyProperties;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.EmailLoginOverride;
import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.IdentityProvider;
import es.construk.authserver.jpa.entity.LoginMethodPolicyEntity;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.EmailLoginOverrideRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.IdentityProviderRepository;
import es.construk.authserver.jpa.repository.LoginMethodPolicyRepository;
import es.construk.authserver.web.AuthenticationEvidence;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Which sign-in methods a login page offers, per scope (client &gt; application &gt; global): the
 * password form, a passkey on its own, a code by e-mail and each external provider, with one of
 * them shown first. A method the server cannot offer (passkeys switched off, a provider disabled)
 * is never on, whatever a scope says.
 *
 * <p>Storage stays backwards compatible: the e-mail code keeps its global switch and its
 * per-scope overrides, and an external provider is on for the applications listed in
 * {@code oidc_idp_app}; everything else lives in {@code oidc_login_method_policy}.
 */
@Service
@RequiredArgsConstructor
public class LoginMethodPolicyService {
  public static final String PASSWORD = "PASSWORD";
  public static final String PASSKEY = "PASSKEY";
  public static final String EMAIL_CODE = "EMAIL_CODE";
  public static final String IDP_PREFIX = "IDP:";

  public static final String GLOBAL = "GLOBAL";
  public static final String APP = "APP";
  public static final String CLIENT = "CLIENT";
  public static final String DEFAULT = "DEFAULT";
  public static final String UNAVAILABLE = "UNAVAILABLE";

  /** Session attribute with the provider of a federated sign-in, for single sign-on checks. */
  public static final String FEDERATED_SLUG = LoginMethodPolicyService.class.getName() + ".idp";

  /** Values a scope sets itself; an absent method or a null default inherits. */
  public record Setting(Map<String, Boolean> methods, String defaultMethod) {
    public Setting {
      Map<String, Boolean> copy = new LinkedHashMap<>();
      if (methods != null) methods.forEach((k, v) -> { if (k != null && v != null) copy.put(k, v); });
      methods = Map.copyOf(copy);
      defaultMethod = defaultMethod == null || defaultMethod.isBlank() ? null : defaultMethod.strip();
    }

    static Setting empty() {
      return new Setting(Map.of(), null);
    }
  }

  /** The answer for one scope, with where each value comes from. */
  public record Resolved(
      Map<String, Boolean> methods,
      Map<String, String> methodSources,
      List<String> allowed,
      String defaultMethod,
      String defaultSource) {}

  /** {@code kind} is PASSWORD, PASSKEY, EMAIL_CODE or IDP. */
  public record CatalogEntry(String id, String kind, String name, boolean available) {}

  public record ScopeView(
      String scope, String code, Setting own, Resolved inherited, Resolved effective, List<CatalogEntry> catalog) {}

  public record ProviderOffer(String slug, String name) {}

  /** What one login page shows: the methods in order (the default first) and the providers. */
  public record LoginOffer(List<String> methods, String defaultMethod, List<ProviderOffer> providers) {}

  private record Layer(String source, Setting setting) {}

  private final LoginMethodPolicyRepository rows;
  private final EmailLoginOverrideRepository emailOverrides;
  private final GlobalSecurityPolicyRepository globals;
  private final IdentityProviderRepository providers;
  private final AppRepository apps;
  private final ClientRepository clients;
  private final PasskeyProperties passkeys;
  private final ObjectProvider<BffPortalAdminProperties> portal;
  private final AuditLogService audit;

  // ===== Catalogue =====

  @Transactional(readOnly = true)
  public List<CatalogEntry> catalog() {
    List<CatalogEntry> out = new ArrayList<>();
    out.add(new CatalogEntry(PASSWORD, PASSWORD, "Usuario y contraseña", true));
    out.add(new CatalogEntry(PASSKEY, PASSKEY, "Passkey", passkeysOn()));
    out.add(new CatalogEntry(EMAIL_CODE, EMAIL_CODE, "Código por correo", true));
    providers.findAll().stream()
        .sorted(Comparator.comparing(IdentityProvider::getName, String.CASE_INSENSITIVE_ORDER))
        .forEach(p -> out.add(new CatalogEntry(IDP_PREFIX + p.getSlug(), "IDP", p.getName(), p.isEnabled())));
    return List.copyOf(out);
  }

  private boolean passkeysOn() {
    return passkeys.isEnabled() && passkeys.isPasswordless();
  }

  // ===== Resolution =====

  @Transactional(readOnly = true)
  public Resolved forClient(String clientId) {
    Client client = clientId == null ? null : clients.findById(clientId).orElse(null);
    if (client == null) return resolve(List.of(globalLayer()), catalog());
    return resolve(List.of(clientLayer(client), appLayer(client.getApp()), globalLayer()), catalog());
  }

  @Transactional(readOnly = true)
  public Resolved forApp(App app) {
    return resolve(List.of(appLayer(app), globalLayer()), catalog());
  }

  @Transactional(readOnly = true)
  public Resolved forGlobal() {
    return resolve(List.of(globalLayer()), catalog());
  }

  /** Whether this client's login page may use the method; false for an unknown client. */
  @Transactional(readOnly = true)
  public boolean allowed(String clientId, String method) {
    if (clientId == null || clients.findById(clientId).isEmpty()) return false;
    return forClient(clientId).allowed().contains(method);
  }

  /** The login page of a client: methods in order, the default first, and the provider names. */
  @Transactional(readOnly = true)
  public LoginOffer offer(String clientId) {
    if (clientId == null || clients.findById(clientId).isEmpty())
      return new LoginOffer(List.of(), null, List.of());
    Resolved r = forClient(clientId);
    List<String> ordered = new ArrayList<>(r.allowed());
    if (r.defaultMethod() != null) {
      ordered.remove(r.defaultMethod());
      ordered.add(0, r.defaultMethod());
    }
    Map<String, String> names =
        catalog().stream().collect(Collectors.toMap(CatalogEntry::id, CatalogEntry::name, (a, b) -> a));
    List<ProviderOffer> idps =
        ordered.stream()
            .filter(id -> id.startsWith(IDP_PREFIX))
            .map(id -> new ProviderOffer(id.substring(IDP_PREFIX.length()), names.get(id)))
            .toList();
    return new LoginOffer(List.copyOf(ordered), r.defaultMethod(), idps);
  }

  /**
   * Whether a browser session signed in with some method may be reused (single sign-on) by this
   * client. A client that does not accept that method asks for a new sign-in with one it accepts.
   */
  @Transactional(readOnly = true)
  public boolean sessionAllowed(String clientId, AuthenticationEvidence evidence, String federatedSlug) {
    if (evidence == null || evidence.methods().isEmpty()) return true;
    Resolved r = forClient(clientId);
    String first = evidence.methods().get(0);
    return switch (first) {
      case "pwd" -> r.allowed().contains(PASSWORD);
      case AuthenticationEvidence.PASSKEY -> r.allowed().contains(PASSKEY);
      case AuthenticationEvidence.EMAIL_CODE -> r.allowed().contains(EMAIL_CODE);
      case AuthenticationEvidence.FEDERATED ->
          federatedSlug == null
              ? r.allowed().stream().anyMatch(id -> id.startsWith(IDP_PREFIX))
              : r.allowed().contains(IDP_PREFIX + federatedSlug);
      default -> true;
    };
  }

  private Resolved resolve(List<Layer> layers, List<CatalogEntry> catalog) {
    Map<String, Boolean> methods = new LinkedHashMap<>();
    Map<String, String> sources = new LinkedHashMap<>();
    List<String> allowed = new ArrayList<>();
    for (CatalogEntry m : catalog) {
      if (!m.available()) {
        methods.put(m.id(), false);
        sources.put(m.id(), UNAVAILABLE);
        continue;
      }
      Boolean on = null;
      String source = DEFAULT;
      for (Layer layer : layers) {
        Boolean v = layer.setting().methods().get(m.id());
        if (v != null) {
          on = v;
          source = layer.source();
          break;
        }
      }
      boolean state = on == null ? defaultOn(m.id()) : on;
      methods.put(m.id(), state);
      sources.put(m.id(), source);
      if (state) allowed.add(m.id());
    }
    String defaultMethod = null;
    String defaultSource = DEFAULT;
    for (Layer layer : layers) {
      String d = layer.setting().defaultMethod();
      if (d != null && allowed.contains(d)) {
        defaultMethod = d;
        defaultSource = layer.source();
        break;
      }
    }
    if (defaultMethod == null && !allowed.isEmpty()) defaultMethod = allowed.get(0);
    return new Resolved(
        Map.copyOf(methods), Map.copyOf(sources), List.copyOf(allowed), defaultMethod, defaultSource);
  }

  /** Without any setting: the password form and passkeys on, providers off (as before). */
  private static boolean defaultOn(String id) {
    return PASSWORD.equals(id) || PASSKEY.equals(id);
  }

  private Layer globalLayer() {
    return new Layer(GLOBAL, globalOwn());
  }

  private Setting globalOwn() {
    var row = rows.findById("global").orElse(null);
    Map<String, Boolean> methods = new LinkedHashMap<>(methods(row));
    methods.put(EMAIL_CODE, globals.findById((short) 1).map(GlobalSecurityPolicyEntity::isEmailLoginEnabled).orElse(false));
    return new Setting(methods, row == null ? null : row.getDefaultMethod());
  }

  private Layer appLayer(App app) {
    return new Layer(APP, app == null ? Setting.empty() : appOwn(app));
  }

  private Setting appOwn(App app) {
    String key = appKey(app.getCode());
    var row = rows.findById(key).orElse(null);
    Map<String, Boolean> methods = new LinkedHashMap<>();
    // A provider listed for the application is on there unless the policy row says otherwise.
    for (IdentityProvider p : providers.findAll())
      if (p.getAppCodes().contains(app.getCode())) methods.put(IDP_PREFIX + p.getSlug(), true);
    methods.putAll(methods(row));
    emailOverrides.findById(key).ifPresent(o -> methods.put(EMAIL_CODE, o.isEnabled()));
    return new Setting(methods, row == null ? null : row.getDefaultMethod());
  }

  private Layer clientLayer(Client client) {
    return new Layer(CLIENT, clientOwn(client));
  }

  private Setting clientOwn(Client client) {
    String key = clientKey(client.getClientId());
    var row = rows.findById(key).orElse(null);
    Map<String, Boolean> methods = new LinkedHashMap<>(methods(row));
    emailOverrides.findById(key).ifPresent(o -> methods.put(EMAIL_CODE, o.isEnabled()));
    return new Setting(methods, row == null ? null : row.getDefaultMethod());
  }

  private static Map<String, Boolean> methods(LoginMethodPolicyEntity row) {
    Map<String, Boolean> out = new LinkedHashMap<>();
    if (row == null) return out;
    for (String id : split(row.getMethodsOn())) out.put(id, true);
    for (String id : split(row.getMethodsOff())) out.put(id, false);
    return out;
  }

  private static List<String> split(String csv) {
    if (csv == null || csv.isBlank()) return List.of();
    return Arrays.stream(csv.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList();
  }

  // ===== Views for the portal =====

  @Transactional(readOnly = true)
  public ScopeView view(String scope, String code) {
    List<CatalogEntry> catalog = catalog();
    return switch (normalize(scope)) {
      case "global" ->
          new ScopeView("global", null, globalOwn(), resolve(List.of(), catalog), forGlobal(), catalog);
      case "app" -> {
        App app = app(code);
        yield new ScopeView("app", app.getCode(), appOwn(app), forGlobal(), forApp(app), catalog);
      }
      case "client" -> {
        Client client = client(code);
        yield new ScopeView(
            "client",
            client.getClientId(),
            clientOwn(client),
            client.getApp() == null ? forGlobal() : forApp(client.getApp()),
            forClient(client.getClientId()),
            catalog);
      }
      default -> throw bad("El ámbito debe ser global, app o client");
    };
  }

  // ===== Changes =====

  @Transactional
  public ScopeView update(String scope, String code, Setting in) {
    Map<String, CatalogEntry> known =
        catalog().stream().collect(Collectors.toMap(CatalogEntry::id, e -> e, (a, b) -> a, LinkedHashMap::new));
    for (var e : in.methods().entrySet()) {
      CatalogEntry m = known.get(e.getKey());
      if (m == null) throw bad("Método desconocido: " + e.getKey());
      if (!m.available() && Boolean.TRUE.equals(e.getValue()))
        throw bad(
            PASSKEY.equals(m.id())
                ? "La entrada con passkey está apagada en el servidor (IDENTITY_PASSKEYS_PASSWORDLESS)."
                : "Ese proveedor está desactivado: actívalo antes en «Proveedores».");
    }
    if (in.defaultMethod() != null && !known.containsKey(in.defaultMethod()))
      throw bad("Método por defecto desconocido: " + in.defaultMethod());
    String normalized = normalize(scope);
    switch (normalized) {
      case "global" -> updateGlobal(in);
      case "app" -> updateApp(app(code), in);
      case "client" -> updateClient(client(code), in);
      default -> throw bad("El ámbito debe ser global, app o client");
    }
    var view = view(normalized, code);
    if (in.defaultMethod() != null && !view.effective().allowed().contains(in.defaultMethod()))
      throw bad("El método por defecto tiene que estar activado en este nivel.");
    requireUsable(normalized, code, view.effective());
    audit.record(
        "LOGIN_METHODS_SET", "LOGIN_METHODS", key(normalized, code), appCodeOf(normalized, code), describe(in));
    return view;
  }

  @Transactional
  public void clear(String scope, String code) {
    String normalized = normalize(scope);
    switch (normalized) {
      case "app" -> {
        App app = app(code);
        String key = appKey(app.getCode());
        rows.findById(key).ifPresent(rows::delete);
        emailOverrides.findById(key).ifPresent(emailOverrides::delete);
        for (IdentityProvider p : providers.findAll())
          if (p.getAppCodes().remove(app.getCode())) providers.save(p);
      }
      case "client" -> {
        Client client = client(code);
        String key = clientKey(client.getClientId());
        rows.findById(key).ifPresent(rows::delete);
        emailOverrides.findById(key).ifPresent(emailOverrides::delete);
      }
      default -> throw bad("Solo se borra la configuración de una aplicación o de un cliente");
    }
    rows.flush();
    requireUsable(normalized, code, view(normalized, code).effective());
    audit.record(
        "LOGIN_METHODS_CLEARED", "LOGIN_METHODS", key(normalized, code), appCodeOf(normalized, code), null);
  }

  /**
   * The provider screen edits the applications that show a provider: those become the
   * application value, so an explicit value saved in this view for the same provider is dropped.
   */
  @Transactional
  public void providerAppsChanged(String slug, Set<String> appCodes) {
    String id = IDP_PREFIX + slug;
    for (String code : appCodes == null ? Set.<String>of() : appCodes)
      rows.findById(appKey(code)).ifPresent(row -> dropMethod(row, id));
  }

  /** A deleted provider disappears from every scope. */
  @Transactional
  public void providerDeleted(String slug) {
    String id = IDP_PREFIX + slug;
    for (var row : rows.findAll()) {
      dropMethod(row, id);
      if (id.equals(row.getDefaultMethod())) {
        row.setDefaultMethod(null);
        rows.save(row);
      }
    }
  }

  private void dropMethod(LoginMethodPolicyEntity row, String id) {
    List<String> on = new ArrayList<>(split(row.getMethodsOn()));
    List<String> off = new ArrayList<>(split(row.getMethodsOff()));
    boolean wasOn = on.remove(id);
    boolean wasOff = off.remove(id);
    if (wasOn || wasOff) {
      row.setMethodsOn(on.isEmpty() ? null : String.join(",", on));
      row.setMethodsOff(off.isEmpty() ? null : String.join(",", off));
      row.setUpdatedAt(Instant.now());
      rows.save(row);
    }
  }

  private void updateGlobal(Setting in) {
    var g = globals.findById((short) 1).orElseThrow(() -> bad("Falta la política global"));
    Boolean email = in.methods().get(EMAIL_CODE);
    if (email != null) {
      g.setEmailLoginEnabled(email);
      globals.save(g);
    }
    saveRow("global", in, false);
  }

  private void updateApp(App app, Setting in) {
    String key = appKey(app.getCode());
    email(key, in.methods().get(EMAIL_CODE));
    // A provider turned on for the application goes to its list of applications (what the
    // provider screen and the previous version read); off or inherit takes it out of that list.
    for (IdentityProvider p : providers.findAll()) {
      Boolean v = in.methods().get(IDP_PREFIX + p.getSlug());
      boolean changed = Boolean.TRUE.equals(v) ? p.getAppCodes().add(app.getCode()) : p.getAppCodes().remove(app.getCode());
      if (changed) providers.save(p);
    }
    saveRow(key, in, true);
  }

  private void updateClient(Client client, Setting in) {
    String key = clientKey(client.getClientId());
    email(key, in.methods().get(EMAIL_CODE));
    saveRow(key, in, false);
  }

  private void saveRow(String key, Setting in, boolean appLevel) {
    Set<String> on = new LinkedHashSet<>();
    Set<String> off = new LinkedHashSet<>();
    in.methods().forEach(
        (id, value) -> {
          if (EMAIL_CODE.equals(id)) return;
          // At application level «on» for a provider lives in its list of applications.
          if (appLevel && id.startsWith(IDP_PREFIX) && value) return;
          (value ? on : off).add(id);
        });
    if (on.isEmpty() && off.isEmpty() && in.defaultMethod() == null) {
      rows.findById(key).ifPresent(rows::delete);
      rows.flush();
      return;
    }
    var row = rows.findById(key).orElseGet(LoginMethodPolicyEntity::new);
    row.setScopeKey(key);
    row.setMethodsOn(on.isEmpty() ? null : String.join(",", on));
    row.setMethodsOff(off.isEmpty() ? null : String.join(",", off));
    row.setDefaultMethod(in.defaultMethod());
    row.setUpdatedAt(Instant.now());
    rows.save(row);
    rows.flush();
  }

  private void email(String key, Boolean enabled) {
    if (enabled == null) {
      emailOverrides.findById(key).ifPresent(emailOverrides::delete);
      return;
    }
    var o = emailOverrides.findById(key).orElseGet(EmailLoginOverride::new);
    o.setScopeKey(key);
    o.setEnabled(enabled);
    o.setUpdatedAt(Instant.now());
    emailOverrides.save(o);
  }

  /**
   * Nobody may be left without a way in: the changed scope and every client below it keep at least
   * one method, and the administration portal keeps the password or a passkey, the only methods
   * an administrator may use.
   */
  private void requireUsable(String scope, String code, Resolved effective) {
    if (effective.allowed().isEmpty())
      throw bad("Con estos ajustes no queda ningún método para entrar. Activa al menos uno.");
    List<Client> below =
        switch (scope) {
          case "global" -> clients.findAll();
          case "app" -> clients.findByApp_Code(code);
          default -> clients.findById(code).map(List::of).orElse(List.of());
        };
    String portalClient = portalClientId();
    for (Client c : below) {
      var allowed = forClient(c.getClientId()).allowed();
      if (allowed.isEmpty())
        throw bad("El cliente " + c.getClientId() + " se quedaría sin ningún método para entrar.");
      if (c.getClientId().equals(portalClient)
          && !allowed.contains(PASSWORD)
          && !allowed.contains(PASSKEY))
        throw bad(
            "El portal de administración debe conservar la contraseña o la passkey: los "
                + "administradores no pueden entrar por correo ni con proveedores externos.");
    }
  }

  private String portalClientId() {
    var p = portal.getIfAvailable();
    return p == null ? null : p.getClientId();
  }

  private static String describe(Setting in) {
    return "default="
        + in.defaultMethod()
        + " methods="
        + in.methods().entrySet().stream()
            .sorted(Map.Entry.comparingByKey())
            .map(e -> e.getKey() + ":" + e.getValue())
            .collect(Collectors.joining(","));
  }

  private App app(String code) {
    if (code == null || code.isBlank()) throw bad("Falta la aplicación");
    return apps.findByCode(code)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));
  }

  private Client client(String id) {
    if (id == null || id.isBlank()) throw bad("Falta el cliente");
    return clients
        .findById(id)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
  }

  private String appCodeOf(String scope, String code) {
    return switch (scope) {
      case "app" -> code;
      case "client" -> clients.findById(code).map(c -> c.getApp() == null ? null : c.getApp().getCode()).orElse(null);
      default -> null;
    };
  }

  static String appKey(String code) {
    return "app:" + code;
  }

  static String clientKey(String clientId) {
    return "client:" + clientId;
  }

  private static String key(String scope, String code) {
    return "global".equals(scope) ? "global" : scope + ":" + code;
  }

  private static String normalize(String scope) {
    return Objects.requireNonNullElse(scope, "").strip().toLowerCase(Locale.ROOT);
  }

  private static ResponseStatusException bad(String message) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
  }
}
