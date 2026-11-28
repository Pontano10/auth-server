package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.EmailMfaOverride;
import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.MfaPolicyEntity;
import es.construk.authserver.jpa.repository.AppAdminUserRepository;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.ClientSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.EmailMfaOverrideRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.MfaPolicyRepository;
import es.construk.authserver.jpa.repository.SecurityPolicyRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.security.MfaFactor;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * One place for the second-factor policy: whether MFA is required, which methods are accepted,
 * the lowest assurance level and how many factors a sign-in needs, per scope (client &gt;
 * application &gt; global) and per role (roles only ever tighten).
 *
 * <p>Storage stays backwards compatible: «Exigir MFA» of the whole system is the existing global
 * cap, the e-mail code keeps its own switch ({@code oidc_email_mfa_override}, ASVS 6.3.6) and the
 * old per-client and per-application columns are still written, so a rollback keeps working.
 */
@Service
@RequiredArgsConstructor
public class MfaScopePolicyService {
  public static final String GLOBAL = "GLOBAL";
  public static final String APP = "APP";
  public static final String CLIENT = "CLIENT";
  public static final String DEFAULT = "DEFAULT";
  public static final String GUARDRAIL = "GUARDRAIL";
  public static final String UNAVAILABLE = "UNAVAILABLE";

  /** Roles whose accounts may be asked for a stronger second factor. */
  public static final List<String> ROLES = List.of("superadmin", "admin", "app-admin");

  /** Values a scope sets itself; null (or an absent method) inherits. */
  public record Setting(
      Boolean requireMfa, Map<String, Boolean> methods, Integer minLevel, Integer factors) {
    public Setting {
      // A method sent as null inherits, exactly like an absent one (Map.copyOf refuses nulls).
      methods =
          methods == null
              ? Map.of()
              : methods.entrySet().stream()
                  .filter(e -> e.getKey() != null && e.getValue() != null)
                  .collect(Collectors.toUnmodifiableMap(Map.Entry::getKey, Map.Entry::getValue));
    }

    static Setting empty() {
      return new Setting(null, Map.of(), null, null);
    }

    boolean isEmpty() {
      return requireMfa == null && methods.isEmpty() && minLevel == null && factors == null;
    }
  }

  /** The answer for one scope, with where each value comes from. */
  public record Resolved(
      boolean requireMfa,
      String requireSource,
      int minLevel,
      String minLevelSource,
      int factors,
      String factorsSource,
      Map<String, Boolean> methods,
      Map<String, String> methodSources,
      List<String> allowed) {}

  public record CatalogEntry(String id, int level, boolean available, boolean phishingResistant) {}

  public record ScopeView(
      String scope,
      String code,
      Setting own,
      Resolved inherited,
      Resolved effective,
      boolean guardrailRequireMfa,
      List<CatalogEntry> catalog) {}

  public record RoleView(String role, Setting own) {}

  /** Role demands for one account: the strictest of the roles it holds. */
  public record RoleDemand(boolean requireMfa, int minLevel, int factors, List<String> roles) {
    static final RoleDemand NONE = new RoleDemand(false, MfaFactor.MIN_LEVEL, 1, List.of());
  }

  private record Layer(String source, Setting setting) {}

  private final MfaPolicyRepository rows;
  private final EmailMfaOverrideRepository emailOverrides;
  private final GlobalSecurityPolicyRepository globals;
  private final SecurityPolicyRepository appLimits;
  private final ClientSecurityPolicyRepository clientLimits;
  private final AppRepository apps;
  private final ClientRepository clients;
  private final UserRoleRepository userRoles;
  private final AppAdminUserRepository appAdmins;
  private final AuditLogService audit;

  public static List<CatalogEntry> catalog() {
    return Arrays.stream(MfaFactor.values())
        .map(f -> new CatalogEntry(f.name(), f.level(), f.available(), f.level() >= 3))
        .toList();
  }

  // ===== Resolution =====

  @Transactional(readOnly = true)
  public Resolved forClient(String clientId) {
    Client client = clients.findById(clientId).orElse(null);
    if (client == null) return resolve(List.of(globalLayer()), guardrail());
    return resolve(List.of(clientLayer(client), appLayer(client.getApp()), globalLayer()), guardrail());
  }

  @Transactional(readOnly = true)
  public Resolved forApp(App app) {
    return resolve(List.of(appLayer(app), globalLayer()), guardrail());
  }

  @Transactional(readOnly = true)
  public Resolved forGlobal() {
    return resolve(List.of(globalLayer()), guardrail());
  }

  /** The strictest demand among the roles the account holds; {@link RoleDemand#NONE} without. */
  @Transactional(readOnly = true)
  public RoleDemand forUserRoles(String userId) {
    if (userId == null) return RoleDemand.NONE;
    List<String> held = new ArrayList<>();
    if (userRoles.existsByUserIdAndAppCodeAndRoleName(userId, "GLOBAL", "superadmin"))
      held.add("superadmin");
    if (userRoles.existsByUserIdAndAppCodeAndRoleName(userId, "GLOBAL", "admin")) held.add("admin");
    if (!appAdmins.findAppsManagedByUserId(userId).isEmpty()) held.add("app-admin");
    boolean require = false;
    int level = MfaFactor.MIN_LEVEL;
    int factors = 1;
    List<String> applied = new ArrayList<>();
    for (String role : held) {
      var row = rows.findById(roleKey(role)).orElse(null);
      if (row == null) continue;
      boolean any = false;
      if (Boolean.TRUE.equals(row.getRequireMfa())) {
        require = true;
        any = true;
      }
      if (row.getMinLevel() != null && row.getMinLevel() > level) {
        level = row.getMinLevel();
        any = true;
      }
      if (row.getFactors() != null && row.getFactors() > factors) {
        factors = row.getFactors();
        any = true;
      }
      if (any) applied.add(role);
    }
    // A level or a number of factors only means something when a second factor is asked for.
    if (level > MfaFactor.MIN_LEVEL || factors > 1) require = true;
    return new RoleDemand(require, level, factors, List.copyOf(applied));
  }

  private boolean guardrail() {
    return globals.findById((short) 1).map(GlobalSecurityPolicyEntity::isGuardRequireMfa).orElse(false);
  }

  private Resolved resolve(List<Layer> layers, boolean guardrail) {
    Boolean require = null;
    String requireSource = DEFAULT;
    Integer level = null;
    String levelSource = DEFAULT;
    Integer factors = null;
    String factorsSource = DEFAULT;
    for (Layer layer : layers) {
      var s = layer.setting();
      if (require == null && s.requireMfa() != null) {
        require = s.requireMfa();
        requireSource = layer.source();
      }
      if (level == null && s.minLevel() != null) {
        level = s.minLevel();
        levelSource = layer.source();
      }
      if (factors == null && s.factors() != null) {
        factors = s.factors();
        factorsSource = layer.source();
      }
    }
    if (guardrail) {
      require = true;
      requireSource = GUARDRAIL;
    }
    int minLevel = level == null ? MfaFactor.MIN_LEVEL : level;
    int count = factors == null ? 1 : factors;
    Map<String, Boolean> methods = new LinkedHashMap<>();
    Map<String, String> sources = new LinkedHashMap<>();
    List<String> allowed = new ArrayList<>();
    for (MfaFactor f : MfaFactor.values()) {
      if (!f.available()) {
        methods.put(f.name(), false);
        sources.put(f.name(), UNAVAILABLE);
        continue;
      }
      Boolean on = null;
      String source = DEFAULT;
      for (Layer layer : layers) {
        Boolean v = layer.setting().methods().get(f.name());
        if (v != null) {
          on = v;
          source = layer.source();
          break;
        }
      }
      boolean state = on == null || on;
      methods.put(f.name(), state);
      sources.put(f.name(), source);
      if (state && f.level() >= minLevel) allowed.add(f.name());
    }
    return new Resolved(
        Boolean.TRUE.equals(require),
        requireSource,
        minLevel,
        levelSource,
        count,
        factorsSource,
        Map.copyOf(methods),
        Map.copyOf(sources),
        List.copyOf(allowed));
  }

  private Layer globalLayer() {
    var row = rows.findById("global").orElse(null);
    Map<String, Boolean> methods = new LinkedHashMap<>(methods(row));
    methods.put(
        MfaFactor.EMAIL_CODE.name(),
        globals.findById((short) 1).map(GlobalSecurityPolicyEntity::isEmailMfaEnabled).orElse(true));
    return new Layer(
        GLOBAL,
        new Setting(
            null, methods, row == null ? null : row.getMinLevel(), row == null ? null : row.getFactors()));
  }

  private Layer appLayer(App app) {
    if (app == null) return new Layer(APP, Setting.empty());
    return new Layer(APP, appOwn(app));
  }

  private Setting appOwn(App app) {
    String key = "app:" + app.getCode();
    var row = rows.findById(key).orElse(null);
    Boolean require = row == null ? null : row.getRequireMfa();
    if (require == null) require = appLimits.findByApp(app).map(e -> e.isRequireMfa()).orElse(null);
    Map<String, Boolean> methods = new LinkedHashMap<>(methods(row));
    emailOverrides.findById(key).ifPresent(o -> methods.put(MfaFactor.EMAIL_CODE.name(), o.isEnabled()));
    return new Setting(
        require, methods, row == null ? null : row.getMinLevel(), row == null ? null : row.getFactors());
  }

  private Layer clientLayer(Client client) {
    return new Layer(CLIENT, clientOwn(client));
  }

  private Setting clientOwn(Client client) {
    String key = "client:" + client.getClientId();
    var row = rows.findById(key).orElse(null);
    Boolean require = row == null ? null : row.getRequireMfa();
    if (require == null) {
      // The old per-client switch only ever added the requirement.
      if (client.isRequireMfa()) require = true;
      else require = clientLimits.findById(client.getClientId()).map(e -> e.getRequireMfa()).orElse(null);
    }
    Map<String, Boolean> methods = new LinkedHashMap<>(methods(row));
    if (methods.isEmpty()) methods.putAll(legacyMethod(client.getMfaMethod()));
    emailOverrides.findById(key).ifPresent(o -> methods.put(MfaFactor.EMAIL_CODE.name(), o.isEnabled()));
    return new Setting(
        require, methods, row == null ? null : row.getMinLevel(), row == null ? null : row.getFactors());
  }

  /** A method fixed with the old per-client field means «only that one» (the mail keeps its switch). */
  private static Map<String, Boolean> legacyMethod(String method) {
    var fixed = MfaFactor.ofMethod(method);
    if (fixed.isEmpty() || fixed.contains(MfaFactor.EMAIL_CODE)) return Map.of();
    Map<String, Boolean> out = new LinkedHashMap<>();
    for (MfaFactor f : MfaFactor.availableFactors()) {
      if (f == MfaFactor.EMAIL_CODE) continue;
      out.put(f.name(), fixed.contains(f));
    }
    return out;
  }

  private static Map<String, Boolean> methods(MfaPolicyEntity row) {
    Map<String, Boolean> out = new LinkedHashMap<>();
    if (row == null) return out;
    for (String id : split(row.getMethodsOn())) out.put(id, true);
    for (String id : split(row.getMethodsOff())) out.put(id, false);
    return out;
  }

  private static List<String> split(String csv) {
    if (csv == null || csv.isBlank()) return List.of();
    return Arrays.stream(csv.split(","))
        .map(String::strip)
        .map(MfaFactor::parse)
        .flatMap(java.util.Optional::stream)
        .filter(f -> f != MfaFactor.EMAIL_CODE)
        .map(MfaFactor::name)
        .toList();
  }

  // ===== Views for the portal =====

  @Transactional(readOnly = true)
  public ScopeView view(String scope, String code) {
    boolean guard = guardrail();
    return switch (normalize(scope)) {
      case "global" -> {
        var row = rows.findById("global").orElse(null);
        Map<String, Boolean> methods = new LinkedHashMap<>(methods(row));
        methods.put(
            MfaFactor.EMAIL_CODE.name(),
            globals.findById((short) 1).map(GlobalSecurityPolicyEntity::isEmailMfaEnabled).orElse(true));
        var own =
            new Setting(
                guard, methods, row == null ? null : row.getMinLevel(), row == null ? null : row.getFactors());
        var defaults = resolve(List.of(), false);
        yield new ScopeView("global", null, own, defaults, forGlobal(), guard, catalog());
      }
      case "app" -> {
        App app = app(code);
        yield new ScopeView(
            "app", app.getCode(), appOwn(app), forGlobal(), forApp(app), guard, catalog());
      }
      case "client" -> {
        Client client = client(code);
        yield new ScopeView(
            "client",
            client.getClientId(),
            clientOwn(client),
            forApp(client.getApp()),
            forClient(client.getClientId()),
            guard,
            catalog());
      }
      default -> throw bad("El ámbito debe ser global, app o client");
    };
  }

  @Transactional(readOnly = true)
  public List<RoleView> roles() {
    return ROLES.stream()
        .map(
            role -> {
              var row = rows.findById(roleKey(role)).orElse(null);
              return new RoleView(
                  role,
                  row == null
                      ? Setting.empty()
                      : new Setting(row.getRequireMfa(), Map.of(), row.getMinLevel(), row.getFactors()));
            })
        .toList();
  }

  // ===== Changes =====

  @Transactional
  public ScopeView update(String scope, String code, Setting in) {
    validateNumbers(in);
    for (var e : in.methods().entrySet()) {
      MfaFactor f = MfaFactor.parse(e.getKey()).orElseThrow(() -> bad("Método desconocido: " + e.getKey()));
      if (!f.available() && Boolean.TRUE.equals(e.getValue()))
        throw bad("Ese método necesita un proveedor externo y aún no está disponible: " + f.name());
    }
    String normalized = normalize(scope);
    switch (normalized) {
      case "global" -> updateGlobal(in);
      case "app" -> updateApp(app(code), in);
      case "client" -> updateClient(client(code), in);
      default -> throw bad("El ámbito debe ser global, app o client");
    }
    var view = view(normalized, code);
    requireUsable(view.effective());
    requireClientsUsable(normalized, code);
    audit.record(
        "MFA_POLICY_SET", "MFA_POLICY", key(normalized, code), appCodeOf(normalized, code), describe(in));
    return view;
  }

  @Transactional
  public void clear(String scope, String code) {
    String normalized = normalize(scope);
    switch (normalized) {
      case "app" -> {
        App app = app(code);
        String key = "app:" + app.getCode();
        rows.deleteById(key);
        rows.flush();
        emailOverrides.findById(key).ifPresent(emailOverrides::delete);
        appLimits.findByApp(app).ifPresent(l -> l.setRequireMfa(false));
      }
      case "client" -> {
        Client client = client(code);
        String key = "client:" + client.getClientId();
        rows.deleteById(key);
        rows.flush();
        emailOverrides.findById(key).ifPresent(emailOverrides::delete);
        client.setRequireMfa(false);
        client.setMfaMethod(null);
        clientLimits.findById(client.getClientId()).ifPresent(l -> l.setRequireMfa(null));
      }
      default -> throw bad("Solo se borra la política de una aplicación o de un cliente");
    }
    requireUsable(view(normalized, code).effective());
    requireClientsUsable(normalized, code);
    audit.record(
        "MFA_POLICY_CLEARED", "MFA_POLICY", key(normalized, code), appCodeOf(normalized, code), null);
  }

  @Transactional
  public List<RoleView> updateRole(String role, Setting in) {
    String r = role == null ? "" : role.strip().toLowerCase(Locale.ROOT);
    if (!ROLES.contains(r)) throw bad("Rol desconocido: " + role);
    validateNumbers(in);
    if (!in.methods().isEmpty()) throw bad("Por rol solo se fija si es obligatorio, el nivel y los factores");
    String key = roleKey(r);
    if (in.isEmpty()) {
      rows.findById(key).ifPresent(rows::delete);
      audit.record("MFA_ROLE_POLICY_CLEARED", "MFA_POLICY", key, null, null);
    } else {
      var row = rows.findById(key).orElseGet(MfaPolicyEntity::new);
      row.setScopeKey(key);
      row.setRequireMfa(in.requireMfa());
      row.setMinLevel(in.minLevel());
      row.setFactors(in.factors());
      row.setUpdatedAt(Instant.now());
      rows.save(row);
      rows.flush();
      requireRoleUsable(r);
      audit.record("MFA_ROLE_POLICY_SET", "MFA_POLICY", key, null, describe(in));
    }
    return roles();
  }

  /**
   * Keeps the new policy in step when a client is written through the client API with the old
   * fields (SDK, configuration import). Those fields are open to global admins without step-up,
   * so they may never loosen a policy set in the MFA view: once a client has its own methods,
   * level or factors, only «require» on is taken. Otherwise «require» on asks for MFA, off drops
   * an own requirement, and a fixed method becomes «only this method», as the migration did.
   */
  @Transactional
  public void legacyClientFields(String clientId, Boolean requireMfa, String mfaMethod) {
    // A blank method (old clients and exports send "") means «no fixed method»: it keeps the list.
    if (mfaMethod != null && mfaMethod.isBlank()) mfaMethod = null;
    if (requireMfa == null && mfaMethod == null) return;
    String key = "client:" + clientId;
    var row = rows.findById(key).orElse(null);
    boolean managed =
        row != null
            && (row.getMethodsOn() != null
                || row.getMethodsOff() != null
                || row.getMinLevel() != null
                || row.getFactors() != null);
    if (managed) {
      if (!Boolean.TRUE.equals(requireMfa) || Boolean.TRUE.equals(row.getRequireMfa())) return;
      row.setRequireMfa(Boolean.TRUE);
    } else {
      List<MfaFactor> fixed = mfaMethod == null ? List.of() : MfaFactor.ofMethod(mfaMethod);
      if (row == null && !Boolean.TRUE.equals(requireMfa) && fixed.isEmpty()) return;
      if (row == null) {
        row = new MfaPolicyEntity();
        row.setScopeKey(key);
      }
      if (requireMfa != null) row.setRequireMfa(requireMfa ? Boolean.TRUE : null);
      if (!fixed.isEmpty()) {
        var on = new ArrayList<String>();
        var off = new ArrayList<String>();
        for (MfaFactor f : MfaFactor.availableFactors()) {
          if (f == MfaFactor.EMAIL_CODE) continue;
          (fixed.contains(f) ? on : off).add(f.name());
        }
        row.setMethodsOn(on.isEmpty() ? null : String.join(",", on));
        row.setMethodsOff(off.isEmpty() ? null : String.join(",", off));
        email(key, fixed.contains(MfaFactor.EMAIL_CODE));
      }
    }
    row.setUpdatedAt(Instant.now());
    rows.save(row);
    audit.record(
        "MFA_POLICY_SET",
        "MFA_POLICY",
        key,
        appCodeOf("client", clientId),
        "legacy client fields: require=" + requireMfa + ", method=" + mfaMethod);
  }

  /** The limits API of an application or client still carries «Exigir MFA»; it lands here too. */
  @Transactional
  public void legacyRequire(String scopeKey, boolean requireMfa) {
    var row = rows.findById(scopeKey).orElseGet(MfaPolicyEntity::new);
    row.setScopeKey(scopeKey);
    row.setRequireMfa(requireMfa);
    row.setUpdatedAt(Instant.now());
    rows.save(row);
  }

  private void updateGlobal(Setting in) {
    var g = globals.findById((short) 1).orElseThrow(() -> bad("Falta la política global"));
    if (in.requireMfa() != null) g.setGuardRequireMfa(in.requireMfa());
    Boolean email = in.methods().get(MfaFactor.EMAIL_CODE.name());
    if (email != null) g.setEmailMfaEnabled(email);
    globals.save(g);
    saveRow("global", null, in);
  }

  private void updateApp(App app, Setting in) {
    String key = "app:" + app.getCode();
    saveRow(key, in.requireMfa(), in);
    email(key, in.methods().get(MfaFactor.EMAIL_CODE.name()));
    // Mirror for a rollback to the previous version, which reads the limits row.
    appLimits.findByApp(app).ifPresent(l -> l.setRequireMfa(Boolean.TRUE.equals(in.requireMfa())));
  }

  private void updateClient(Client client, Setting in) {
    String key = "client:" + client.getClientId();
    saveRow(key, in.requireMfa(), in);
    email(key, in.methods().get(MfaFactor.EMAIL_CODE.name()));
    // Mirror for a rollback; the method list now lives in the policy.
    client.setRequireMfa(Boolean.TRUE.equals(in.requireMfa()));
    client.setMfaMethod(null);
    clientLimits.findById(client.getClientId()).ifPresent(l -> l.setRequireMfa(in.requireMfa()));
  }

  private void saveRow(String key, Boolean require, Setting in) {
    var row = rows.findById(key).orElseGet(MfaPolicyEntity::new);
    row.setScopeKey(key);
    row.setRequireMfa(require);
    Set<String> on = new LinkedHashSet<>();
    Set<String> off = new LinkedHashSet<>();
    in.methods().forEach(
        (id, value) -> {
          MfaFactor f = MfaFactor.parse(id).orElseThrow();
          if (f == MfaFactor.EMAIL_CODE) return;
          (value ? on : off).add(f.name());
        });
    row.setMethodsOn(on.isEmpty() ? null : String.join(",", on));
    row.setMethodsOff(off.isEmpty() ? null : String.join(",", off));
    row.setMinLevel(in.minLevel());
    row.setFactors(in.factors());
    row.setUpdatedAt(Instant.now());
    rows.save(row);
    rows.flush();
  }

  private void email(String key, Boolean enabled) {
    if (enabled == null) {
      emailOverrides.findById(key).ifPresent(emailOverrides::delete);
      return;
    }
    var o = emailOverrides.findById(key).orElseGet(EmailMfaOverride::new);
    o.setScopeKey(key);
    o.setEnabled(enabled);
    o.setUpdatedAt(Instant.now());
    emailOverrides.save(o);
  }

  /** A policy nobody can meet would lock everyone out: at least as many methods as factors. */
  private static void requireUsable(Resolved r) {
    requireUsable("", r.allowed(), r.factors());
  }

  private static void requireUsable(String where, List<String> allowed, int factors) {
    if (allowed.isEmpty())
      throw bad(
          where
              + "Con estos ajustes no queda ningún método permitido. Baja el nivel mínimo o activa otro método.");
    if (factors > distinctKinds(allowed))
      throw bad(
          where
              + "Se piden "
              + factors
              + " factores, pero solo hay "
              + distinctKinds(allowed)
              + " métodos distintos permitidos.");
  }

  /**
   * P2.25-B: a change higher up must not leave a client below it with a policy nobody can meet
   * (a client that switched methods off inherits a stricter level, for instance). Clients without
   * people signing in (only {@code client_credentials}) never ask for a second factor.
   */
  private void requireClientsUsable(String scope, String code) {
    for (Client c : interactiveClients(scope, code)) {
      var r = forClient(c.getClientId());
      requireUsable("El cliente " + c.getClientId() + " no podría cumplirse. ", r.allowed(), r.factors());
    }
  }

  /** A role applies to every sign-in of its holders, so every client must still be reachable. */
  private void requireRoleUsable(String role) {
    var row = rows.findById(roleKey(role)).orElse(null);
    if (row == null) return;
    int level = row.getMinLevel() == null ? MfaFactor.MIN_LEVEL : row.getMinLevel();
    int factors = row.getFactors() == null ? 1 : row.getFactors();
    for (Client c : interactiveClients("global", null)) {
      var r = forClient(c.getClientId());
      int floor = Math.max(level, r.minLevel());
      List<String> allowed =
          r.allowed().stream()
              .filter(id -> MfaFactor.parse(id).map(f -> f.level() >= floor).orElse(false))
              .toList();
      requireUsable(
          "Con esta exigencia del rol, el cliente " + c.getClientId() + " no podría cumplirse. ",
          allowed,
          Math.max(factors, r.factors()));
    }
  }

  /** Clients a person signs in to, below the given scope. */
  public List<Client> interactiveClients(String scope, String code) {
    List<Client> below =
        switch (normalize(scope)) {
          case "app" -> clients.findByApp_Code(code);
          case "client" -> clients.findById(code).map(List::of).orElse(List.of());
          default -> clients.findAll();
        };
    return below.stream().filter(MfaScopePolicyService::interactive).toList();
  }

  /** Without grant types the client is taken as interactive: the safe reading for this check. */
  static boolean interactive(Client c) {
    var grants = c.getAllowedGrantTypes();
    return grants == null
        || grants.isEmpty()
        || grants.stream().anyMatch(g -> !"client_credentials".equals(g.getGrantType()));
  }

  /** Both kinds of passkey are one challenge (WebAuthn), so they count once. */
  static int distinctKinds(List<String> allowed) {
    return (int)
        allowed.stream()
            .map(id -> MfaFactor.parse(id).map(f -> f.webauthn() ? "WEBAUTHN" : f.name()).orElse(id))
            .distinct()
            .count();
  }

  private static void validateNumbers(Setting in) {
    if (in.minLevel() != null && (in.minLevel() < MfaFactor.MIN_LEVEL || in.minLevel() > MfaFactor.MAX_LEVEL))
      throw bad("El nivel mínimo va de 1 a 3");
    if (in.factors() != null && (in.factors() < 1 || in.factors() > MfaFactor.MAX_FACTORS))
      throw bad("Los factores van de 1 a " + MfaFactor.MAX_FACTORS);
  }

  private static String describe(Setting in) {
    return "require="
        + in.requireMfa()
        + " minLevel="
        + in.minLevel()
        + " factors="
        + in.factors()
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

  private static String key(String scope, String code) {
    return "global".equals(scope) ? "global" : scope + ":" + code;
  }

  static String roleKey(String role) {
    return "role:" + role;
  }

  private static String normalize(String scope) {
    return Objects.requireNonNullElse(scope, "").strip().toLowerCase(Locale.ROOT);
  }

  private static ResponseStatusException bad(String message) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
  }
}
