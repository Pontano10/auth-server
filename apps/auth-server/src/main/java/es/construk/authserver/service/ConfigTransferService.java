package es.construk.authserver.service;

import es.construk.authserver.data.config.ConfigDocument;
import es.construk.authserver.data.config.ConfigDocument.AppConfig;
import es.construk.authserver.data.config.ConfigDocument.AudienceConfig;
import es.construk.authserver.data.config.ConfigDocument.ClientConfig;
import es.construk.authserver.data.config.ConfigDocument.EndpointConfig;
import es.construk.authserver.data.config.ConfigImportResult;
import es.construk.authserver.data.config.ConfigImportResult.Action;
import es.construk.authserver.data.request.AppCreateRequest;
import es.construk.authserver.data.request.AppUpdateRequest;
import es.construk.authserver.data.request.AudienceCreateRequest;
import es.construk.authserver.data.request.ClientAudiencesUpdateRequest;
import es.construk.authserver.data.request.ClientCreateRequest;
import es.construk.authserver.data.request.ClientUpdateRequest;
import es.construk.authserver.data.request.EndpointPolicyRolesRequest;
import es.construk.authserver.data.request.EndpointPolicyUpsertRequest;
import es.construk.authserver.data.request.RoleCreateRequest;
import es.construk.authserver.data.response.AppResponse;
import es.construk.authserver.data.response.AudienceResponse;
import es.construk.authserver.data.response.ClientResponse;
import es.construk.authserver.data.response.EndpointPolicyResponse;
import es.construk.authserver.data.response.RoleResponse;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Exports and imports the configuration of apps. Everything goes through the admin services, so an
 * import is validated and audited exactly like the same changes made by hand. It only creates and
 * updates: it never deletes anything, and it never reads or writes secrets of existing clients.
 */
@Service
@RequiredArgsConstructor
public class ConfigTransferService {
  static final int MAX_APPS = 200;
  private static final long DEFAULT_ACCESS_TTL = 900L;
  private static final long DEFAULT_ID_TTL = 900L;
  private static final long DEFAULT_REFRESH_TTL = 2_592_000L;

  static final String CREATE = "CREAR";
  static final String UPDATE = "ACTUALIZAR";
  static final String SAME = "SIN_CAMBIOS";

  private final AdminAppService apps;
  private final AdminRoleService roles;
  private final AdminAudienceService audiences;
  private final AppRepository appRepository;
  private final ClientRepository clientRepository;
  private final GroupService groups;
  private final AdminEmailLoginService emailLogin;
  private final AdminEmailMfaService emailMfa;
  private final AdminAttributeService attributes;
  private final AdminSelfRegistrationService selfRegistration;
  private final AdminAppWebhookService webhooks;
  private final AuditLogService audit;
  private final PlatformTransactionManager transactions;
  private final SessionSecurityService sessionSecurity;
  private final MfaScopePolicyService mfaScopes;
  private final LoginMethodPolicyService loginMethodPolicy;
  private final MfaPolicyImpactService mfaImpact;

  /** Configuration of one app, or of all of them when {@code appCode} is null. */
  @Transactional(readOnly = true)
  public ConfigDocument export(String appCode) {
    List<AppResponse> selected =
        appCode == null ? apps.listApps() : List.of(apps.getApp(appCode));
    List<AppConfig> result =
        selected.stream()
            .sorted(Comparator.comparing(AppResponse::code))
            .map(this::exportApp)
            .toList();
    // Groups span several apps, so they only travel in a full export.
    var groupConfigs = appCode == null ? groups.exportConfig() : List.<ConfigDocument.GroupConfig>of();
    var emailLoginConfigs =
        appCode == null
            ? emailLogin.list().stream()
                .map(o -> new ConfigDocument.EmailLoginConfig(o.scope(), o.code(), o.enabled()))
                .toList()
            : List.<ConfigDocument.EmailLoginConfig>of();
    var emailMfaConfigs =
        appCode == null
            ? emailMfa.list().stream()
                .map(o -> new ConfigDocument.EmailLoginConfig(o.scope(), o.code(), o.enabled()))
                .toList()
            : List.<ConfigDocument.EmailLoginConfig>of();
    return new ConfigDocument(
        ConfigDocument.FORMATO,
        Instant.now(),
        result,
        groupConfigs,
        emailLoginConfigs,
        emailMfaConfigs,
        appCode == null ? sessionSecurity.exportSettings("global") : null,
        appCode == null ? mfaConfig(mfaScopes.view("global", null).own()) : null,
        appCode == null ? exportMfaRoles() : null,
        appCode == null ? loginConfig(loginMethodPolicy.view("global", null).own()) : null);
  }

  /** The three administration roles, each with what it sets (an empty object: nothing). */
  private Map<String, ConfigDocument.MfaPolicyConfig> exportMfaRoles() {
    Map<String, ConfigDocument.MfaPolicyConfig> out = new java.util.TreeMap<>();
    for (var role : mfaScopes.roles()) out.put(role.role(), mfaConfig(role.own()));
    return out;
  }

  private static ConfigDocument.MfaPolicyConfig mfaConfig(MfaScopePolicyService.Setting s) {
    return new ConfigDocument.MfaPolicyConfig(s.requireMfa(), s.methods(), s.minLevel(), s.factors());
  }

  private static ConfigDocument.LoginMethodsConfig loginConfig(LoginMethodPolicyService.Setting s) {
    return new ConfigDocument.LoginMethodsConfig(s.methods(), s.defaultMethod());
  }

  /**
   * Dry run when {@code apply} is false: the whole import is executed and rolled back, so the plan
   * is validated by the real services. When applying, any failure propagates and undoes everything
   * (it joins the step-up transaction when there is one).
   */
  public ConfigImportResult importConfig(
      ConfigDocument document, Map<String, String> secrets, boolean apply) {
    return importConfig(document, secrets, apply, null);
  }

  /**
   * As above. When the document carries MFA settings (P2.26), the whole import is measured like a
   * change in the MFA view: the dry run reports the accounts it would leave without a way in, and
   * applying needs {@code acceptAffected} of at least that number (409 otherwise). Locking out
   * the importing administrator or every superadministrator is always refused.
   */
  public ConfigImportResult importConfig(
      ConfigDocument document, Map<String, String> secrets, boolean apply, Integer acceptAffected) {
    return importConfig(document, secrets, apply, acceptAffected, null);
  }

  /**
   * As above; {@code acceptFingerprint} (the {@code huella} of the dry run) also refuses an import
   * whose affected accounts differ from the reviewed ones, even in the same number (P2.28).
   */
  public ConfigImportResult importConfig(
      ConfigDocument document,
      Map<String, String> secrets,
      boolean apply,
      Integer acceptAffected,
      String acceptFingerprint) {
    Map<String, String> secretMap = secrets == null ? Map.of() : secrets;
    List<Action> actions = new ArrayList<>();
    TransactionTemplate tx = new TransactionTemplate(transactions);
    // Re-importing what is already in place changes no MFA setting: nothing to measure, so the
    // accounts are not walked (and no row stays locked meanwhile) for an unchanged document.
    boolean measured = touchesMfa(document) && !mfaAlreadyInPlace(document);
    java.util.function.Supplier<Object> work =
        () -> {
          run(document, secretMap, actions);
          return null;
        };
    if (apply) {
      return tx.execute(
          status -> {
            if (measured) mfaImpact.enforceImport(work, acceptAffected, acceptFingerprint);
            else work.get();
            long changes = actions.stream().filter(a -> !SAME.equals(a.accion())).count();
            audit.record("IMPORT_CONFIG", "CONFIG", "import", null, "cambios=" + changes);
            return new ConfigImportResult(true, true, actions, null);
          });
    }
    return tx.execute(
        status -> {
          status.setRollbackOnly();
          try {
            if (!measured) {
              work.get();
              return new ConfigImportResult(false, true, actions, null);
            }
            var impact = mfaImpact.measureImport(work);
            var summary = mfaSummary(impact);
            if (impact.locksYouOut())
              return new ConfigImportResult(
                  false, false, actions,
                  "Con esta importación tu propia cuenta no podría entrar en el portal.", summary);
            if (impact.leavesNoSuperadmin())
              return new ConfigImportResult(
                  false, false, actions,
                  "Con esta importación ningún superadministrador podría entrar en el portal.",
                  summary);
            return new ConfigImportResult(false, true, actions, null, summary);
          } catch (ResponseStatusException ex) {
            return new ConfigImportResult(false, false, actions, ex.getReason());
          }
        });
  }

  /** User names only (never e-mail), as the MFA view shows them to a superadministrator. */
  public static ConfigImportResult.MfaImpact mfaSummary(MfaPolicyImpactService.Impact impact) {
    return new ConfigImportResult.MfaImpact(
        impact.affected(),
        impact.alreadyBlocked(),
        impact.includesYou(),
        impact.locksYouOut(),
        impact.leavesNoSuperadmin(),
        impact.checkedAccounts(),
        impact.accounts().stream().map(MfaPolicyImpactService.AffectedAccount::username).toList(),
        impact.fingerprint());
  }

  /**
   * Whether the document can change who passes MFA: the new MFA settings, the old per-client
   * fields or the switches of the mailed code as second factor. Other imports are not measured.
   */
  static boolean touchesMfa(ConfigDocument d) {
    if (d == null) return false;
    if (d.mfaPolicy() != null || (d.mfaRoles() != null && !d.mfaRoles().isEmpty())) return true;
    if (!nullToEmpty(d.emailMfa()).isEmpty()) return true;
    for (AppConfig app : nullToEmpty(d.apps())) {
      if (app == null) continue;
      if (app.mfaPolicy() != null) return true;
      for (ClientConfig c : nullToEmpty(app.clients()))
        if (c != null && (c.mfaPolicy() != null || c.requireMfa() || !blank(c.mfaMethod())))
          return true;
    }
    return false;
  }

  /**
   * True only when every MFA setting of the document equals what each scope already holds, so the
   * import cannot change who gets in. Anything unknown, new or different answers false and the
   * import is measured as usual.
   */
  private boolean mfaAlreadyInPlace(ConfigDocument d) {
    if (d.mfaPolicy() != null
        && !d.mfaPolicy().equals(mfaConfig(mfaScopes.view("global", null).own()))) return false;
    if (d.mfaRoles() != null && !d.mfaRoles().isEmpty()) {
      var current = exportMfaRoles();
      for (var e : d.mfaRoles().entrySet())
        if (!Objects.equals(e.getValue(), current.get(e.getKey()))) return false;
    }
    if (!nullToEmpty(d.emailMfa()).isEmpty()) {
      var current =
          emailMfa.list().stream()
              .map(o -> new ConfigDocument.EmailLoginConfig(o.scope(), o.code(), o.enabled()))
              .collect(java.util.stream.Collectors.toSet());
      if (!current.equals(new HashSet<>(d.emailMfa()))) return false;
    }
    for (AppConfig app : nullToEmpty(d.apps())) {
      if (app == null) continue;
      // Existence is checked first: a lookup that throws would mark the caller's transaction.
      boolean appExists = app.code() != null && appRepository.findByCode(app.code()).isPresent();
      if (app.mfaPolicy() != null && !appExists) return false;
      if (app.mfaPolicy() != null
          && !app.mfaPolicy().equals(mfaConfig(mfaScopes.view("app", app.code()).own())))
        return false;
      for (ClientConfig c : nullToEmpty(app.clients())) {
        if (c == null) continue;
        boolean carriesMfa = c.mfaPolicy() != null || c.requireMfa() || !blank(c.mfaMethod());
        if (carriesMfa && (c.clientId() == null || !clientRepository.existsById(c.clientId())))
          return false;
        if (c.mfaPolicy() != null) {
          if (!c.mfaPolicy().equals(mfaConfig(mfaScopes.view("client", c.clientId()).own())))
            return false;
        } else if (c.requireMfa() || !blank(c.mfaMethod())) {
          ClientConfig now = exportClient(apps.getClient(c.clientId()), app.code(), false);
          if (now.requireMfa() != c.requireMfa() || !Objects.equals(now.mfaMethod(), c.mfaMethod()))
            return false;
        }
      }
    }
    return true;
  }

  // === Export ===

  private AppConfig exportApp(AppResponse app) {
    String code = app.code();
    List<String> roleNames =
        sorted(roles.listRoles(code).stream().map(RoleResponse::name).toList());
    List<AudienceConfig> audienceConfigs =
        audiences.listAudiences(code).stream()
            .sorted(Comparator.comparing(AudienceResponse::aud))
            .map(
                a ->
                    new AudienceConfig(
                        a.aud(),
                        blankToNull(a.description()),
                        audiences.listEndpointPolicies(code, a.id()).stream()
                            .map(this::exportEndpoint)
                            .sorted(
                                Comparator.comparing(EndpointConfig::httpMethod)
                                    .thenComparing(EndpointConfig::pathPattern))
                            .toList()))
            .toList();
    List<ClientConfig> clientConfigs =
        apps.listClients(code).stream()
            .sorted(Comparator.comparing(ClientResponse::clientId))
            .map(c -> exportClient(c, code, true))
            .toList();
    return new AppConfig(
        code,
        app.name(),
        blankToNull(app.description()),
        app.accessTokenFormat() == null ? "INHERIT" : app.accessTokenFormat(),
        roleNames,
        audienceConfigs,
        clientConfigs,
        exportBranding(code),
        exportAttributes(code, clientConfigs),
        exportSelfRegistration(code),
        exportWebhook(code),
        sessionSecurity.exportSettings("app:" + code),
        mfaConfig(mfaScopes.view("app", code).own()),
        loginConfig(loginMethodPolicy.view("app", code).own()));
  }

  /** Switch and destination of the user-event webhook; never the secret. Null if never configured. */
  private ConfigDocument.WebhookConfig exportWebhook(String code) {
    if ("GLOBAL".equals(code)) return null; // the administration app has no webhook
    var view = webhooks.get(code);
    return view.url() == null ? null : new ConfigDocument.WebhookConfig(view.enabled(), view.url(), view.roleEvents());
  }

  /** Null while the app has never configured open registration (the default: off). */
  private ConfigDocument.SelfRegistrationConfig exportSelfRegistration(String code) {
    if ("GLOBAL".equals(code)) return null; // the administration app has no open registration
    var view = selfRegistration.get(code);
    var config =
        new ConfigDocument.SelfRegistrationConfig(
            view.enabled(), view.defaultRole(), view.termsVersion(), view.termsUrl());
    return new ConfigDocument.SelfRegistrationConfig(false, null, null, null).equals(config)
        ? null
        : config;
  }

  /** The app's attributes with their default and client values; null when the app has none. */
  private List<ConfigDocument.AttributeConfig> exportAttributes(
      String code, List<ClientConfig> clientConfigs) {
    var definitions = attributes.definitions(code);
    if (definitions.isEmpty()) return null;
    Map<Long, Map<String, String>> perClient = new HashMap<>();
    for (ClientConfig client : clientConfigs)
      for (var value : attributes.forClient(code, client.clientId()))
        if (value.value() != null)
          perClient
              .computeIfAbsent(value.defId(), k -> new java.util.TreeMap<>())
              .put(client.clientId(), value.value());
    return definitions.stream()
        .map(
            d ->
                new ConfigDocument.AttributeConfig(
                    d.key(),
                    d.label(),
                    d.type(),
                    d.defaultValue(),
                    perClient.getOrDefault(d.id(), Map.of())))
        .toList();
  }

  private ConfigDocument.Branding exportBranding(String code) {
    var app = appRepository.findByCode(code).orElseThrow();
    var branding =
        new ConfigDocument.Branding(
            app.getBrandingTitle(),
            app.getBrandingColor(),
            app.getBrandingMessage(),
            app.getBrandingLogo(),
            app.getBrandingLang(),
            exportTexts(app),
            AppBranding.palette(app),
            // Always written ("" when none) so that importing the document clears a footer too.
            app.getBrandingFooter() == null ? "" : app.getBrandingFooter());
    return new ConfigDocument.Branding(null, null, null, null, null, Map.of(), Map.of(), "")
            .equals(branding)
        ? null
        : branding;
  }

  /** Always present (maybe empty) so that importing the document reproduces the texts exactly. */
  private static Map<String, ConfigDocument.BrandingText> exportTexts(es.construk.authserver.jpa.entity.App app) {
    Map<String, ConfigDocument.BrandingText> out = new java.util.TreeMap<>();
    AppBranding.texts(app)
        .forEach((lang, t) -> out.put(lang, new ConfigDocument.BrandingText(t.title(), t.message())));
    return out;
  }

  private EndpointConfig exportEndpoint(EndpointPolicyResponse ep) {
    return new EndpointConfig(
        ep.httpMethod(),
        ep.pathPattern(),
        blankToNull(ep.description()),
        ep.enabled(),
        sorted(ep.roles()));
  }

  private ClientConfig exportClient(ClientResponse c, String appCode, boolean withAudiences) {
    return normalize(
        new ClientConfig(
            c.clientId(),
            c.confidential(),
            c.requirePkce(),
            c.accessTokenTtl(),
            c.idTokenTtl(),
            c.refreshTokenTtl(),
            c.requireMfa(),
            c.mfaMethod(),
            c.redirectUris(),
            c.postLogoutRedirectUris(),
            c.scopes(),
            c.grantTypes(),
            c.accessTokenFormat(),
            c.backchannelLogoutUri(),
            c.backchannelLogoutSessionRequired(),
            c.tokenEndpointAuthMethod(),
            c.tokenEndpointAuthSigningAlg(),
            c.clientJwks(),
            c.subjectType(),
            c.sectorIdentifierUri(),
            c.idTokenSignedResponseAlg(),
            c.allowedClaims(),
            withAudiences
                ? audiences.clientAudiences(appCode, c.clientId()).stream()
                    .map(AudienceResponse::aud)
                    .toList()
                : null,
            // Only a confidential client can be first-party; public clients never carry the mark.
            c.confidential() ? apps.isFirstParty(c.clientId()) : null,
            // ALL is the default: exported only when the client uses multigrupo (P2.22).
            groupModeForExport(c.clientId()),
            // Off is the default: exported only when the client requires DPoP.
            apps.isDpopRequired(c.clientId()) ? Boolean.TRUE : null,
            // Off is the default: exported only when the client requires PAR.
            apps.isParRequired(c.clientId()) ? Boolean.TRUE : null,
            sessionSecurity.exportSettings("client:" + c.clientId()),
            clientRepository.findById(c.clientId()).orElseThrow().isTokenLifetimesInherited(),
            mfaConfig(mfaScopes.view("client", c.clientId()).own()),
            loginConfig(loginMethodPolicy.view("client", c.clientId()).own())));
  }

  // === Import ===

  /**
   * What one import carries from step to step, passed explicitly (no thread-bound state). {@code
   * mailLogin} and {@code mailFactor} are the older e-mail lists of the document by scope key: when
   * one names a scope that also brings the new settings, the list decides the mailed code there
   * (and reports the change, as it always did), so reimporting stays stable.
   */
  private record Run(
      Map<String, String> secrets,
      List<Action> actions,
      Map<String, Boolean> mailLogin,
      Map<String, Boolean> mailFactor) {}

  private static Map<String, Boolean> byKey(List<ConfigDocument.EmailLoginConfig> list) {
    Map<String, Boolean> out = new HashMap<>();
    for (var e : nullToEmpty(list))
      if (e != null && !blank(e.scope()) && !blank(e.code()))
        out.put(e.scope().trim().toLowerCase(Locale.ROOT) + ":" + e.code().trim(), e.enabled());
    return out;
  }

  private void run(ConfigDocument document, Map<String, String> secrets, List<Action> actions) {
    validate(document);
    runValidated(
        document,
        new Run(secrets, actions, byKey(document.emailLogin()), byKey(document.emailMfa())));
  }

  private void runValidated(ConfigDocument document, Run run) {
    List<Action> actions = run.actions();
    if (document.sessionSecurity() != null) {
      boolean same = sessionSecurity.normalizeSettings(document.sessionSecurity())
          .equals(sessionSecurity.exportSettings("global"));
      if (!same) sessionSecurity.updateGlobal(document.sessionSecurity());
      actions.add(new Action("SESION", "global", same ? SAME : UPDATE));
    }
    importGlobalPolicies(document, run);
    // In code order, whatever the document's order: two imports touching the same apps reach
    // their rows (and the role catalog lock of each app) in the same sequence, which makes a
    // deadlock between applications less likely. The common lock is still pending (P2.28).
    List<AppConfig> inOrder = new ArrayList<>(document.apps());
    inOrder.sort(java.util.Comparator.comparing(a -> a.code().trim()));
    for (AppConfig doc : inOrder) importApp(doc, run);
    // Groups last: their roles and attributes belong to apps created above.
    // Also in code order (same reason as the apps; P2.28).
    List<ConfigDocument.GroupConfig> groupsInOrder = new ArrayList<>();
    for (ConfigDocument.GroupConfig group : nullToEmpty(document.groups())) {
      if (group == null || blank(group.slug())) throw bad("Hay un grupo sin código");
      groupsInOrder.add(group);
    }
    groupsInOrder.sort(java.util.Comparator.comparing(g -> g.slug().trim()));
    for (ConfigDocument.GroupConfig group : groupsInOrder)
      actions.add(new Action("GRUPO", group.slug().trim(), groups.importConfig(group)));
    // E-mail login switches after apps and clients: a switch needs its target to exist.
    for (ConfigDocument.EmailLoginConfig login : nullToEmpty(document.emailLogin())) {
      if (login == null || blank(login.scope()) || blank(login.code()))
        throw bad("Hay un ajuste de acceso por correo sin ámbito o código");
      var in =
          new AdminEmailLoginService.Override(login.scope().trim(), login.code().trim(), login.enabled());
      actions.add(
          new Action(
              "ACCESO_CORREO",
              in.scope().toLowerCase(java.util.Locale.ROOT) + ":" + in.code(),
              emailLogin.importConfig(in)));
    }
    for (ConfigDocument.EmailLoginConfig factor : nullToEmpty(document.emailMfa())) {
      if (factor == null || blank(factor.scope()) || blank(factor.code()))
        throw bad("Hay un ajuste de correo como segundo factor sin ámbito o código");
      var in =
          new AdminEmailMfaService.Override(
              factor.scope().trim(), factor.code().trim(), factor.enabled());
      actions.add(
          new Action(
              "CORREO_SEGUNDO_FACTOR",
              in.scope().toLowerCase(java.util.Locale.ROOT) + ":" + in.code(),
              emailMfa.importConfig(in)));
    }
  }

  /**
   * Global MFA policy, its roles and the global sign-in methods (P2.26), right after the global
   * session: apps and clients are then checked against what they will inherit.
   */
  private void importGlobalPolicies(ConfigDocument document, Run run) {
    List<Action> actions = run.actions();
    if (document.mfaPolicy() != null) importMfa("global", null, document.mfaPolicy(), run);
    if (document.loginMethods() != null)
      importLogin("global", null, document.loginMethods(), run);
    if (document.mfaRoles() != null) {
      Map<String, MfaScopePolicyService.Setting> current = new HashMap<>();
      mfaScopes.roles().forEach(r -> current.put(r.role(), r.own()));
      for (var e : document.mfaRoles().entrySet()) {
        String role = e.getKey() == null ? "" : e.getKey().strip().toLowerCase(Locale.ROOT);
        if (!current.containsKey(role)) throw bad("Rol de MFA desconocido: " + e.getKey());
        if (e.getValue() == null) continue;
        var wanted = setting(e.getValue());
        boolean same = wanted.equals(current.get(role));
        if (!same) mfaScopes.updateRole(role, wanted);
        actions.add(new Action("MFA", "role:" + role, same ? SAME : UPDATE));
      }
    }
  }

  private static MfaScopePolicyService.Setting setting(ConfigDocument.MfaPolicyConfig c) {
    return new MfaScopePolicyService.Setting(c.requireMfa(), c.methods(), c.minLevel(), c.factors());
  }

  private static boolean isEmpty(MfaScopePolicyService.Setting s) {
    return s.requireMfa() == null && s.methods().isEmpty() && s.minLevel() == null && s.factors() == null;
  }

  /** Own values replace the scope's; in an app or client an empty object restores inheritance. */
  private void importMfa(String scope, String code, ConfigDocument.MfaPolicyConfig in, Run run) {
    String key = "global".equals(scope) ? "global" : scope + ":" + code;
    var own = mfaScopes.view(scope, code).own();
    Map<String, Boolean> factors = new HashMap<>(in.methods());
    // The document's older e-mail list names this scope: it is applied at the end and decides
    // the mailed code, so here the mail stays exactly as it is.
    if (run.mailFactor().containsKey(key)) keepMail(factors, own.methods());
    var wanted =
        new MfaScopePolicyService.Setting(in.requireMfa(), factors, in.minLevel(), in.factors());
    boolean same = wanted.equals(own) || (isEmpty(wanted) && isEmpty(own));
    if (!same) {
      if (isEmpty(wanted) && !"global".equals(scope)) mfaScopes.clear(scope, code);
      else mfaScopes.update(scope, code, wanted);
    }
    run.actions().add(new Action("MFA", key, same ? SAME : UPDATE));
  }

  private static void keepMail(Map<String, Boolean> wanted, Map<String, Boolean> own) {
    Boolean current = own.get("EMAIL_CODE");
    if (current == null) wanted.remove("EMAIL_CODE");
    else wanted.put("EMAIL_CODE", current);
  }

  private void importLogin(
      String scope, String code, ConfigDocument.LoginMethodsConfig in, Run run) {
    var known = new HashSet<String>();
    loginMethodPolicy.catalog().forEach(m -> known.add(m.id()));
    // A provider of the source installation that does not exist here: switching it off is
    // harmless and dropped; offering it (or showing it first) needs the provider created here.
    Map<String, Boolean> methods = new java.util.TreeMap<>();
    for (var e : in.methods().entrySet()) {
      String id = e.getKey().strip();
      if (id.startsWith("IDP:") && !known.contains(id)) {
        if (Boolean.TRUE.equals(e.getValue()))
          throw bad(
              "El proveedor " + id.substring(4) + " no existe en este entorno: créalo en"
                  + " «Proveedores» antes de importar (" + scope + (code == null ? "" : " " + code) + ")");
        continue;
      }
      methods.put(id, e.getValue());
    }
    if (in.defaultMethod() != null && in.defaultMethod().startsWith("IDP:") && !known.contains(in.defaultMethod()))
      throw bad("El método por defecto " + in.defaultMethod() + " no existe en este entorno");
    String key = "global".equals(scope) ? "global" : scope + ":" + code;
    var own = loginMethodPolicy.view(scope, code).own();
    if (run.mailLogin().containsKey(key)) keepMail(methods, own.methods());
    var wanted = new LoginMethodPolicyService.Setting(methods, in.defaultMethod());
    boolean empty = wanted.methods().isEmpty() && wanted.defaultMethod() == null;
    boolean same =
        wanted.equals(own) || (empty && own.methods().isEmpty() && own.defaultMethod() == null);
    if (!same) {
      if (empty && !"global".equals(scope)) loginMethodPolicy.clear(scope, code);
      else loginMethodPolicy.update(scope, code, wanted);
    }
    run.actions().add(new Action("METODOS_INICIO", key, same ? SAME : UPDATE));
  }

  private void validate(ConfigDocument document) {
    if (document == null || !Objects.equals(document.formato(), ConfigDocument.FORMATO))
      throw bad("Formato de configuración no soportado (se espera formato 1)");
    if (nullToEmpty(document.apps()).isEmpty() && nullToEmpty(document.groups()).isEmpty())
      throw bad("El documento no contiene aplicaciones");
    if (document.apps().size() > MAX_APPS)
      throw bad("El documento supera el máximo de " + MAX_APPS + " aplicaciones");
    Set<String> codes = new HashSet<>();
    for (AppConfig app : document.apps()) {
      if (app == null || blank(app.code())) throw bad("Hay una aplicación sin código");
      if (blank(app.name())) throw bad("La aplicación " + app.code() + " no tiene nombre");
      if (!codes.add(app.code().trim()))
        throw bad("La aplicación " + app.code().trim() + " está repetida en el documento");
    }
  }

  private void importApp(AppConfig doc, Run run) {
    List<Action> actions = run.actions();
    String code = doc.code().trim();
    boolean exists = appRepository.findByCode(code).isPresent();
    if (!exists) {
      apps.createApp(new AppCreateRequest(code, doc.name(), doc.description(), doc.accessTokenFormat()));
      actions.add(new Action("APP", code, CREATE));
    } else {
      AppResponse current = apps.getApp(code);
      String format = doc.accessTokenFormat();
      boolean same =
          doc.name().trim().equals(current.name())
              && Objects.equals(blankToNull(doc.description()), blankToNull(current.description()))
              && (format == null || format.equalsIgnoreCase(current.accessTokenFormat()));
      if (same) {
        actions.add(new Action("APP", code, SAME));
      } else {
        apps.updateApp(code, new AppUpdateRequest(doc.name(), doc.description(), format));
        actions.add(new Action("APP", code, UPDATE));
      }
    }

    importBranding(doc, code, actions);
    importRoles(doc, code, exists, actions);
    Map<String, Long> audienceIds = importAudiences(doc, code, exists, actions);
    if (doc.sessionSecurity() != null) {
      boolean same = sessionSecurity.normalizeSettings(doc.sessionSecurity())
          .equals(sessionSecurity.exportSettings("app:" + code));
      if (!same) sessionSecurity.updateApp(code, doc.sessionSecurity());
      actions.add(new Action("SESION", "app:" + code, same ? SAME : UPDATE));
    }
    // P2.26: before the clients, which are checked against what they inherit. The older e-mail
    // lists of the document (emailLogin, emailMfa) are applied at the end and decide the mail.
    if (doc.mfaPolicy() != null) importMfa("app", code, doc.mfaPolicy(), run);
    if (doc.loginMethods() != null) importLogin("app", code, doc.loginMethods(), run);
    // Clients in identifier order too (P2.28): the same rows in the same sequence on every import.
    List<ClientConfig> clientsInOrder = new ArrayList<>(nullToEmpty(doc.clients()));
    clientsInOrder.sort(
        java.util.Comparator.nullsFirst(
            java.util.Comparator.comparing(
                (ClientConfig c) -> c.clientId() == null ? "" : c.clientId().trim())));
    for (ClientConfig client : clientsInOrder) importClient(client, code, audienceIds, run);
    // Attributes after clients: client values need their client to exist.
    importAttributes(doc, code, actions);
    // After roles: the default role must exist. Goes through the admin service (validated, audited).
    importSelfRegistration(doc, code, actions);
    importWebhook(doc, code, actions);
  }

  /**
   * The secret never travels. A webhook that has no secret yet in this installation is imported
   * switched off: switching it on from the portal shows its first secret once, as usual.
   */
  private void importWebhook(AppConfig doc, String code, List<Action> actions) {
    var in = doc.webhook();
    if (in == null) return;
    if ("GLOBAL".equals(code))
      throw bad(
          "La aplicación de administración (GLOBAL) no admite webhook de eventos: quita «webhook»"
              + " de esa aplicación en el documento.");
    var current = webhooks.get(code);
    boolean enable = in.enabled() && current.hasSecret();
    boolean sameRoleEvents =
        in.roleEvents() == null || in.roleEvents().booleanValue() == current.roleEvents();
    if (current.enabled() == enable
        && Objects.equals(current.url(), blankToNull(in.url()))
        && sameRoleEvents) {
      actions.add(new Action("WEBHOOK", code, SAME));
      return;
    }
    webhooks.configure(code, enable, in.url(), in.roleEvents());
    actions.add(new Action("WEBHOOK", code, UPDATE));
  }

  private void importSelfRegistration(AppConfig doc, String code, List<Action> actions) {
    var in = doc.selfRegistration();
    if (in == null) return;
    if ("GLOBAL".equals(code))
      throw bad(
          "La aplicación de administración (GLOBAL) no admite registro abierto: quita"
              + " «selfRegistration» de esa aplicación en el documento.");
    var current = selfRegistration.get(code);
    boolean same =
        current.enabled() == in.enabled()
            && Objects.equals(current.defaultRole(), blankToNull(in.defaultRole()))
            && Objects.equals(current.termsVersion(), blankToNull(in.termsVersion()))
            && Objects.equals(current.termsUrl(), blankToNull(in.termsUrl()));
    if (same) {
      actions.add(new Action("REGISTRO_ABIERTO", code, SAME));
      return;
    }
    selfRegistration.configure(
        code, in.enabled(), in.defaultRole(), in.termsVersion(), in.termsUrl());
    actions.add(new Action("REGISTRO_ABIERTO", code, UPDATE));
  }

  /**
   * Creates missing attributes and updates labels, defaults and client values that differ. Like the
   * rest of the import it never deletes: an attribute, default or client value missing from the
   * document is kept. The type of an existing attribute cannot change.
   */
  private void importAttributes(AppConfig doc, String code, List<Action> actions) {
    for (ConfigDocument.AttributeConfig in : nullToEmpty(doc.attributes())) {
      if (in == null || blank(in.key()))
        throw bad("La aplicación " + code + " tiene un atributo sin clave");
      String key = in.key().trim();
      String target = code + "/" + key;
      var current =
          attributes.definitions(code).stream().filter(d -> d.key().equals(key)).findFirst();
      AdminAttributeService.Definition def;
      String result;
      if (current.isEmpty()) {
        def = attributes.create(code, key, in.label(), in.type());
        result = CREATE;
      } else {
        def = current.get();
        if (in.type() != null && !in.type().trim().equalsIgnoreCase(def.type()))
          throw bad("El atributo " + target + " ya existe con otro tipo");
        result = SAME;
        if (in.label() != null && !in.label().strip().equals(def.label())) {
          def = attributes.rename(code, def.id(), in.label());
          result = UPDATE;
        }
      }
      if (!blank(in.defaultValue()) && !in.defaultValue().strip().equals(def.defaultValue())) {
        String before = def.defaultValue();
        def = attributes.setDefault(code, def.id(), in.defaultValue());
        if (!Objects.equals(before, def.defaultValue()) && SAME.equals(result)) result = UPDATE;
      }
      for (var entry : new java.util.TreeMap<>(in.clients()).entrySet()) {
        if (blank(entry.getValue())) continue;
        Long defId = def.id();
        String before =
            attributes.forClient(code, entry.getKey()).stream()
                .filter(v -> v.defId().equals(defId))
                .findFirst()
                .map(AdminAttributeService.Value::value)
                .orElse(null);
        if (entry.getValue().strip().equals(before)) continue;
        String after = attributes.setForClient(code, entry.getKey(), defId, entry.getValue()).value();
        if (!Objects.equals(before, after) && SAME.equals(result)) result = UPDATE;
      }
      actions.add(new Action("ATRIBUTO", target, result));
    }
  }

  private void importBranding(AppConfig doc, String code, List<Action> actions) {
    if (doc.branding() == null) return;
    var wanted =
        AppBranding.validate(
            new AppBranding.Values(
                doc.branding().title(),
                doc.branding().color(),
                doc.branding().message(),
                doc.branding().logo()));
    var app = appRepository.findByCode(code).orElseThrow();
    var current =
        new AppBranding.Values(
            app.getBrandingTitle(),
            app.getBrandingColor(),
            app.getBrandingMessage(),
            app.getBrandingLogo());
    String wantedLang = AppBranding.lang(doc.branding().lang());
    // A document from before per-language texts has none: those stay as they are.
    var currentTexts = AppBranding.texts(app);
    var wantedTexts = doc.branding().texts() == null ? currentTexts : importTexts(doc.branding().texts());
    // Same for the palette and the footer (documents from before them have neither).
    var currentPalette = AppBranding.palette(app);
    var wantedPalette =
        doc.branding().palette() == null
            ? currentPalette
            : AppBranding.validatePalette(doc.branding().palette());
    String wantedFooter =
        doc.branding().footer() == null
            ? app.getBrandingFooter()
            : AppBranding.footer(doc.branding().footer());
    if (current.equals(wanted)
        && Objects.equals(app.getBrandingLang(), wantedLang)
        && currentTexts.equals(wantedTexts)
        && currentPalette.equals(wantedPalette)
        && Objects.equals(app.getBrandingFooter(), wantedFooter)) {
      actions.add(new Action("MARCA", code, SAME));
      return;
    }
    app.setBrandingTitle(wanted.title());
    app.setBrandingColor(wanted.color());
    app.setBrandingMessage(wanted.message());
    app.setBrandingLogo(wanted.logo());
    app.setBrandingLang(wantedLang);
    AppBranding.storeTexts(app, wantedTexts);
    AppBranding.storePalette(app, wantedPalette);
    app.setBrandingFooter(wantedFooter);
    appRepository.save(app);
    actions.add(new Action("MARCA", code, UPDATE));
  }

  private static Map<String, AppBranding.Texts> importTexts(Map<String, ConfigDocument.BrandingText> in) {
    Map<String, AppBranding.Texts> texts = new java.util.HashMap<>();
    in.forEach(
        (lang, t) -> texts.put(lang, t == null ? null : new AppBranding.Texts(t.title(), t.message())));
    return AppBranding.validateTexts(texts);
  }

  private void importRoles(AppConfig doc, String code, boolean exists, List<Action> actions) {
    Set<String> current = new HashSet<>();
    if (exists) roles.listRoles(code).forEach(r -> current.add(r.name()));
    for (String name : sorted(doc.roles())) {
      if (current.contains(name)) {
        actions.add(new Action("ROL", code + "/" + name, SAME));
      } else {
        roles.createRole(code, new RoleCreateRequest(name));
        current.add(name);
        actions.add(new Action("ROL", code + "/" + name, CREATE));
      }
    }
  }

  private Map<String, Long> importAudiences(
      AppConfig doc, String code, boolean exists, List<Action> actions) {
    Map<String, AudienceResponse> current = new LinkedHashMap<>();
    if (exists) audiences.listAudiences(code).forEach(a -> current.put(a.aud(), a));
    Map<String, Long> ids = new HashMap<>();
    current.forEach((aud, a) -> ids.put(aud, a.id()));

    for (AudienceConfig audience : nullToEmpty(doc.audiences())) {
      if (audience == null || blank(audience.aud()))
        throw bad("Hay una audiencia sin valor en la aplicación " + code);
      String aud = audience.aud().trim();
      AudienceResponse existing = current.get(aud);
      boolean audienceExists = existing != null;
      Long id;
      if (!audienceExists) {
        id = audiences.createAudience(code, new AudienceCreateRequest(aud, audience.description())).id();
        ids.put(aud, id);
        actions.add(new Action("AUDIENCIA", code + "/" + aud, CREATE));
      } else {
        id = existing.id();
        if (Objects.equals(blankToNull(audience.description()), blankToNull(existing.description()))) {
          actions.add(new Action("AUDIENCIA", code + "/" + aud, SAME));
        } else {
          audiences.updateAudience(code, id, new AudienceCreateRequest(aud, audience.description()));
          actions.add(new Action("AUDIENCIA", code + "/" + aud, UPDATE));
        }
      }
      importEndpoints(audience, code, id, audienceExists, actions);
    }
    return ids;
  }

  private void importEndpoints(
      AudienceConfig audience, String code, Long audienceId, boolean exists, List<Action> actions) {
    Map<String, EndpointPolicyResponse> current = new HashMap<>();
    if (exists)
      audiences
          .listEndpointPolicies(code, audienceId)
          .forEach(ep -> current.put(endpointKey(ep.httpMethod(), ep.pathPattern()), ep));

    for (EndpointConfig ep : nullToEmpty(audience.endpoints())) {
      if (ep == null || blank(ep.httpMethod()) || blank(ep.pathPattern()))
        throw bad("Hay un endpoint sin método o ruta en la audiencia " + audience.aud());
      String method = ep.httpMethod().trim().toUpperCase(Locale.ROOT);
      String path = ep.pathPattern().trim();
      String label = code + "/" + audience.aud().trim() + " " + method + " " + path;
      List<String> desiredRoles = sorted(ep.roles());
      EndpointPolicyResponse existing = current.get(endpointKey(method, path));
      if (existing == null) {
        EndpointPolicyResponse created =
            audiences.createEndpointPolicy(
                code,
                audienceId,
                new EndpointPolicyUpsertRequest(method, path, ep.description(), ep.enabled()));
        if (!desiredRoles.isEmpty())
          audiences.setEndpointPolicyRoles(
              code, created.id(), new EndpointPolicyRolesRequest(desiredRoles));
        actions.add(new Action("ENDPOINT", label, CREATE));
        continue;
      }
      boolean sameFields =
          Objects.equals(blankToNull(ep.description()), blankToNull(existing.description()))
              && ep.enabled() == existing.enabled();
      boolean sameRoles = desiredRoles.equals(sorted(existing.roles()));
      if (sameFields && sameRoles) {
        actions.add(new Action("ENDPOINT", label, SAME));
        continue;
      }
      if (!sameFields)
        audiences.updateEndpointPolicy(
            code,
            audienceId,
            existing.id(),
            new EndpointPolicyUpsertRequest(method, path, ep.description(), ep.enabled()));
      if (!sameRoles)
        audiences.setEndpointPolicyRoles(
            code, existing.id(), new EndpointPolicyRolesRequest(desiredRoles));
      actions.add(new Action("ENDPOINT", label, UPDATE));
    }
  }

  private void importClient(
      ClientConfig raw,
      String code,
      Map<String, Long> audienceIds,
      Run run) {
    Map<String, String> secrets = run.secrets();
    List<Action> actions = run.actions();
    if (raw == null || blank(raw.clientId()))
      throw bad("Hay un cliente sin client_id en la aplicación " + code);
    ClientConfig doc = normalize(raw);
    String clientId = doc.clientId();
    Client existing = clientRepository.findById(clientId).orElse(null);
    if (existing != null
        && (existing.getApp() == null || !code.equals(existing.getApp().getCode())))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "El client_id " + clientId + " pertenece a otra aplicación");

    if (existing == null) {
      apps.createClient(code, toCreate(doc, secrets.get(clientId)));
      actions.add(new Action("CLIENTE", clientId, CREATE));
    } else {
      ClientConfig current = exportClient(apps.getClient(clientId), code, false);
      // With the MFA policy in the document (P2.26) the older requireMfa/mfaMethod say nothing:
      // the policy below decides, and those two fields stay as the client has them.
      ClientConfig wanted =
          doc.mfaPolicy() == null ? doc : withLegacyMfa(doc, current.requireMfa(), current.mfaMethod());
      if (withoutAudiences(wanted).equals(withoutAudiences(current))) {
        actions.add(new Action("CLIENTE", clientId, SAME));
      } else {
        apps.updateClient(clientId, toUpdate(wanted));
        actions.add(new Action("CLIENTE", clientId, UPDATE));
      }
    }

    // Absent means "leave as it is"; the admin service validates (confidential only) and audits.
    if (Boolean.TRUE.equals(doc.firstParty()) && !doc.confidential())
      throw bad(
          "El cliente "
              + clientId
              + " es público y no puede marcarse como propio («firstParty»): solo los clientes"
              + " confidenciales. Quita «firstParty» o hazlo confidencial.");
    if (doc.firstParty() != null && apps.isFirstParty(clientId) != doc.firstParty()) {
      apps.setFirstParty(clientId, doc.firstParty());
      actions.add(new Action("CLIENTE_PROPIO", clientId, UPDATE));
    }
    // Absent means "leave as it is" (P2.22).
    if (doc.groupMode() != null) {
      es.construk.authserver.jpa.entity.GroupMode wanted;
      try {
        wanted = es.construk.authserver.jpa.entity.GroupMode.valueOf(doc.groupMode());
      } catch (IllegalArgumentException ex) {
        throw bad("Modo de grupo no válido en el cliente " + clientId);
      }
      if (apps.getGroupMode(clientId) != wanted) {
        apps.setGroupMode(clientId, wanted);
        actions.add(new Action("CLIENTE_MULTIGRUPO", clientId, UPDATE));
      }
    }

    // Absent means "leave as it is" (DPoP, ASVS 10.4.14).
    if (doc.dpopBoundAccessTokens() != null
        && apps.isDpopRequired(clientId) != doc.dpopBoundAccessTokens()) {
      apps.setDpopRequired(clientId, doc.dpopBoundAccessTokens());
      actions.add(new Action("CLIENTE_DPOP", clientId, UPDATE));
    }

    // Absent means "leave as it is" (PAR, ASVS 10.4.13).
    if (doc.requirePushedAuthorizationRequests() != null
        && apps.isParRequired(clientId) != doc.requirePushedAuthorizationRequests()) {
      apps.setParRequired(clientId, doc.requirePushedAuthorizationRequests());
      actions.add(new Action("CLIENTE_PAR", clientId, UPDATE));
    }

    if (doc.sessionSecurity() != null || doc.tokenLifetimesInherited() != null) {
      Client client = clientRepository.findById(clientId).orElseThrow();
      var own = sessionSecurity.exportSettings("client:" + clientId);
      var wanted = doc.sessionSecurity() == null
          ? own : sessionSecurity.normalizeSettings(doc.sessionSecurity());
      boolean inherited = doc.tokenLifetimesInherited() == null
          ? client.isTokenLifetimesInherited() : doc.tokenLifetimesInherited();
      boolean same = own.equals(wanted) && client.isTokenLifetimesInherited() == inherited;
      if (!same) sessionSecurity.importClientSettings(clientId, wanted, inherited);
      actions.add(new Action("SESION", "client:" + clientId, same ? SAME : UPDATE));
    }

    // After the client fields: the policy replaces what the older requireMfa/mfaMethod set.
    if (doc.mfaPolicy() != null) importMfa("client", clientId, doc.mfaPolicy(), run);
    if (doc.loginMethods() != null) importLogin("client", clientId, doc.loginMethods(), run);

    if (raw.audiences() == null) return;
    Set<String> desired = new HashSet<>(sorted(raw.audiences()));
    Set<String> now = new HashSet<>();
    if (existing != null)
      audiences.clientAudiences(code, clientId).forEach(a -> now.add(a.aud()));
    if (desired.equals(now)) return;
    List<Long> ids = new ArrayList<>();
    for (String aud : desired.stream().sorted().toList()) {
      Long id = audienceIds.get(aud);
      if (id == null)
        throw bad("La audiencia " + aud + " del cliente " + clientId + " no existe en la app " + code);
      ids.add(id);
    }
    audiences.setClientAudiences(code, clientId, new ClientAudiencesUpdateRequest(ids));
    actions.add(new Action("CLIENTE_AUDIENCIAS", clientId, UPDATE));
  }

  private static ClientCreateRequest toCreate(ClientConfig c, String secret) {
    return new ClientCreateRequest(
        c.clientId(),
        blankToNull(secret),
        c.requirePkce(),
        c.confidential(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? null : c.accessTokenTtl(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? null : c.idTokenTtl(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? null : c.refreshTokenTtl(),
        c.requireMfa(),
        c.mfaMethod(),
        c.redirectUris(),
        c.postLogoutRedirectUris(),
        c.scopes(),
        c.grantTypes(),
        c.accessTokenFormat(),
        c.backchannelLogoutUri(),
        c.backchannelLogoutSessionRequired(),
        c.tokenEndpointAuthMethod(),
        c.tokenEndpointAuthSigningAlg(),
        c.clientJwks(),
        c.subjectType(),
        c.sectorIdentifierUri(),
        c.idTokenSignedResponseAlg(),
        c.allowedClaims());
  }

  private static ClientUpdateRequest toUpdate(ClientConfig c) {
    return new ClientUpdateRequest(
        null,
        c.requirePkce(),
        c.confidential(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? null : c.accessTokenTtl(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? null : c.idTokenTtl(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? null : c.refreshTokenTtl(),
        c.requireMfa(),
        c.mfaMethod(),
        c.redirectUris(),
        c.postLogoutRedirectUris(),
        c.scopes(),
        c.grantTypes(),
        c.accessTokenFormat(),
        c.backchannelLogoutUri(),
        c.backchannelLogoutSessionRequired(),
        c.tokenEndpointAuthMethod(),
        c.tokenEndpointAuthSigningAlg(),
        c.clientJwks(),
        c.subjectType(),
        c.sectorIdentifierUri(),
        c.idTokenSignedResponseAlg(),
        c.allowedClaims());
  }

  /** Same canonical form for what is stored and what the document says, so equal means equal. */
  static ClientConfig normalize(ClientConfig c) {
    String method =
        blankToNull(c.tokenEndpointAuthMethod()) != null
            ? c.tokenEndpointAuthMethod().trim()
            : (c.confidential() ? "client_secret_basic" : "none");
    return new ClientConfig(
        c.clientId().trim(),
        c.confidential(),
        !c.confidential() || c.requirePkce(),
        c.accessTokenTtl() > 0 ? c.accessTokenTtl() : DEFAULT_ACCESS_TTL,
        c.idTokenTtl() > 0 ? c.idTokenTtl() : DEFAULT_ID_TTL,
        c.refreshTokenTtl() > 0 ? c.refreshTokenTtl() : DEFAULT_REFRESH_TTL,
        c.requireMfa(),
        blankToNull(c.mfaMethod()),
        sorted(c.redirectUris()),
        sorted(c.postLogoutRedirectUris()),
        sorted(c.scopes()),
        sorted(c.grantTypes()),
        c.accessTokenFormat() == null ? "INHERIT" : c.accessTokenFormat().trim().toUpperCase(Locale.ROOT),
        blankToNull(c.backchannelLogoutUri()),
        c.backchannelLogoutSessionRequired(),
        method,
        blankToNull(c.tokenEndpointAuthSigningAlg()) == null ? "RS256" : c.tokenEndpointAuthSigningAlg().trim(),
        blankToNull(c.clientJwks()),
        blankToNull(c.subjectType()) == null ? "public" : c.subjectType().trim().toLowerCase(Locale.ROOT),
        blankToNull(c.sectorIdentifierUri()),
        blankToNull(c.idTokenSignedResponseAlg()) == null ? "RS256" : c.idTokenSignedResponseAlg().trim(),
        sorted(c.allowedClaims()),
        c.audiences() == null ? null : sorted(c.audiences()),
        c.firstParty(),
        blankToNull(c.groupMode()) == null ? null : c.groupMode().trim().toUpperCase(Locale.ROOT),
        c.dpopBoundAccessTokens(),
        c.requirePushedAuthorizationRequests(),
        c.sessionSecurity(),
        c.tokenLifetimesInherited(),
        c.mfaPolicy(),
        c.loginMethods());
  }

  private static ClientConfig withLegacyMfa(ClientConfig c, boolean requireMfa, String mfaMethod) {
    return new ClientConfig(
        c.clientId(), c.confidential(), c.requirePkce(), c.accessTokenTtl(), c.idTokenTtl(),
        c.refreshTokenTtl(), requireMfa, mfaMethod, c.redirectUris(), c.postLogoutRedirectUris(),
        c.scopes(), c.grantTypes(), c.accessTokenFormat(), c.backchannelLogoutUri(),
        c.backchannelLogoutSessionRequired(), c.tokenEndpointAuthMethod(),
        c.tokenEndpointAuthSigningAlg(), c.clientJwks(), c.subjectType(), c.sectorIdentifierUri(),
        c.idTokenSignedResponseAlg(), c.allowedClaims(), c.audiences(), c.firstParty(),
        c.groupMode(), c.dpopBoundAccessTokens(), c.requirePushedAuthorizationRequests(),
        c.sessionSecurity(), c.tokenLifetimesInherited(), c.mfaPolicy(), c.loginMethods());
  }

  private static ClientConfig withoutAudiences(ClientConfig c) {
    return new ClientConfig(
        c.clientId(),
        c.confidential(),
        c.requirePkce(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? 1L : c.accessTokenTtl(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? 1L : c.idTokenTtl(),
        Boolean.TRUE.equals(c.tokenLifetimesInherited()) ? 1L : c.refreshTokenTtl(),
        c.requireMfa(),
        c.mfaMethod(),
        c.redirectUris(),
        c.postLogoutRedirectUris(),
        c.scopes(),
        c.grantTypes(),
        c.accessTokenFormat(),
        c.backchannelLogoutUri(),
        c.backchannelLogoutSessionRequired(),
        c.tokenEndpointAuthMethod(),
        c.tokenEndpointAuthSigningAlg(),
        c.clientJwks(),
        c.subjectType(),
        c.sectorIdentifierUri(),
        c.idTokenSignedResponseAlg(),
        c.allowedClaims(),
        null);
  }

  private static String endpointKey(String method, String path) {
    return method.trim().toUpperCase(Locale.ROOT) + " " + path.trim();
  }

  private static List<String> sorted(List<String> values) {
    if (values == null) return List.of();
    return values.stream()
        .filter(Objects::nonNull)
        .map(String::trim)
        .filter(v -> !v.isEmpty())
        .distinct()
        .sorted()
        .toList();
  }

  private static <T> List<T> nullToEmpty(List<T> values) {
    return values == null ? List.of() : values;
  }

  private static boolean blank(String value) {
    return value == null || value.isBlank();
  }

  private String groupModeForExport(String clientId) {
    var mode = apps.getGroupMode(clientId);
    return mode == es.construk.authserver.jpa.entity.GroupMode.ALL ? null : mode.name();
  }

  private static String blankToNull(String value) {
    return blank(value) ? null : value.trim();
  }

  private static ResponseStatusException bad(String reason) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, reason);
  }
}
