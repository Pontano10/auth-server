package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ClientSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.EmailMfaOverride;
import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.MfaPolicyEntity;
import es.construk.authserver.jpa.entity.SecurityPolicyEntity;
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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

/** Per-scope and per-role MFA policy: resolution, views, validation and the old fields. */
class MfaScopePolicyServiceTest {
  private final MfaPolicyRepository rows = mock(MfaPolicyRepository.class);
  private final EmailMfaOverrideRepository emails = mock(EmailMfaOverrideRepository.class);
  private final GlobalSecurityPolicyRepository globals = mock(GlobalSecurityPolicyRepository.class);
  private final SecurityPolicyRepository appLimits = mock(SecurityPolicyRepository.class);
  private final ClientSecurityPolicyRepository clientLimits =
      mock(ClientSecurityPolicyRepository.class);
  private final AppRepository apps = mock(AppRepository.class);
  private final ClientRepository clients = mock(ClientRepository.class);
  private final UserRoleRepository roles = mock(UserRoleRepository.class);
  private final AppAdminUserRepository appAdmins = mock(AppAdminUserRepository.class);
  private final AuditLogService audit = mock(AuditLogService.class);
  private final MfaScopePolicyService service =
      new MfaScopePolicyService(
          rows, emails, globals, appLimits, clientLimits, apps, clients, roles, appAdmins, audit);

  private final Map<String, MfaPolicyEntity> stored = new HashMap<>();
  private final Map<String, EmailMfaOverride> overrides = new HashMap<>();
  private final GlobalSecurityPolicyEntity global = new GlobalSecurityPolicyEntity();
  private final App app = new App();
  private final Client client = new Client("c");

  @BeforeEach
  void setup() {
    app.setCode("APP");
    client.setApp(app);
    global.setEmailMfaEnabled(true);
    when(globals.findById((short) 1)).thenReturn(Optional.of(global));
    when(rows.findById(anyString()))
        .thenAnswer(i -> Optional.ofNullable(stored.get(i.<String>getArgument(0))));
    when(rows.save(any()))
        .thenAnswer(
            i -> {
              MfaPolicyEntity e = i.getArgument(0);
              stored.put(e.getScopeKey(), e);
              return e;
            });
    doAnswer(i -> stored.remove(i.<String>getArgument(0))).when(rows).deleteById(anyString());
    doAnswer(i -> stored.remove(i.<MfaPolicyEntity>getArgument(0).getScopeKey()))
        .when(rows)
        .delete(any());
    when(emails.findById(anyString()))
        .thenAnswer(i -> Optional.ofNullable(overrides.get(i.<String>getArgument(0))));
    when(emails.save(any()))
        .thenAnswer(
            i -> {
              EmailMfaOverride o = i.getArgument(0);
              overrides.put(o.getScopeKey(), o);
              return o;
            });
    doAnswer(i -> overrides.remove(i.<EmailMfaOverride>getArgument(0).getScopeKey()))
        .when(emails)
        .delete(any());
    when(apps.findByCode("APP")).thenReturn(Optional.of(app));
    when(clients.findById("c")).thenReturn(Optional.of(client));
    when(appLimits.findByApp(app)).thenReturn(Optional.empty());
    when(clientLimits.findById("c")).thenReturn(Optional.empty());
    when(appAdmins.findAppsManagedByUserId(anyString())).thenReturn(List.of());
  }

  private MfaPolicyEntity row(String key) {
    var r = new MfaPolicyEntity();
    r.setScopeKey(key);
    stored.put(key, r);
    return r;
  }

  private static ResponseStatusException refused(Runnable call) {
    return assertThrows(ResponseStatusException.class, call::run);
  }

  @Test
  void theClientWinsOverItsApplicationWhichWinsOverGlobal() {
    var g = row("global");
    g.setMinLevel(2);
    g.setMethodsOff("COORDINATE_CARD");
    var a = row("app:APP");
    a.setRequireMfa(true);
    a.setFactors(2);
    var c = row("client:c");
    c.setMethodsOff("TOTP, NOPE");
    c.setMinLevel(1);
    var r = service.forClient("c");
    assertTrue(r.requireMfa());
    assertEquals(MfaScopePolicyService.APP, r.requireSource());
    assertEquals(1, r.minLevel());
    assertEquals(MfaScopePolicyService.CLIENT, r.minLevelSource());
    assertEquals(2, r.factors());
    assertFalse(r.methods().get("TOTP"));
    assertEquals(MfaScopePolicyService.CLIENT, r.methodSources().get("TOTP"));
    assertEquals(MfaScopePolicyService.GLOBAL, r.methodSources().get("COORDINATE_CARD"));
    assertEquals(MfaScopePolicyService.UNAVAILABLE, r.methodSources().get("PUSH"));
    assertTrue(r.allowed().contains("EMAIL_CODE"));
    // An unknown client resolves against the global policy only; the global cap always requires.
    global.setGuardRequireMfa(true);
    var unknown = service.forClient("x");
    assertTrue(unknown.requireMfa());
    assertEquals(MfaScopePolicyService.GUARDRAIL, unknown.requireSource());
    assertEquals(2, service.forGlobal().minLevel());
    assertEquals(2, service.forApp(app).factors());
  }

  @Test
  void theOldClientFieldsStillCountWithoutANewRow() {
    client.setRequireMfa(true);
    client.setMfaMethod("WEBAUTHN");
    var r = service.forClient("c");
    assertTrue(r.requireMfa());
    assertEquals(List.of("EMAIL_CODE", "WEBAUTHN_PLATFORM", "WEBAUTHN_KEY"), r.allowed());
    client.setRequireMfa(false);
    client.setMfaMethod("EMAIL_CODE");
    var limits = new ClientSecurityPolicyEntity();
    limits.setRequireMfa(true);
    when(clientLimits.findById("c")).thenReturn(Optional.of(limits));
    var withLimits = service.forClient("c");
    assertTrue(withLimits.requireMfa());
    assertTrue(withLimits.methods().get("TOTP"));
    var appLimit = new SecurityPolicyEntity();
    appLimit.setRequireMfa(true);
    when(appLimits.findByApp(app)).thenReturn(Optional.of(appLimit));
    assertTrue(service.forApp(app).requireMfa());
    var email = new EmailMfaOverride();
    email.setScopeKey("app:APP");
    email.setEnabled(false);
    overrides.put("app:APP", email);
    assertFalse(service.forApp(app).methods().get("EMAIL_CODE"));
  }

  @Test
  void rolesTakeTheStrictestDemand() {
    assertEquals(MfaScopePolicyService.RoleDemand.NONE, service.forUserRoles(null));
    when(roles.existsByUserIdAndAppCodeAndRoleName("u", "GLOBAL", "superadmin")).thenReturn(true);
    when(roles.existsByUserIdAndAppCodeAndRoleName("u", "GLOBAL", "admin")).thenReturn(true);
    when(appAdmins.findAppsManagedByUserId("u")).thenReturn(List.of(app));
    var sa = row("role:superadmin");
    sa.setMinLevel(3);
    var ad = row("role:admin");
    ad.setRequireMfa(true);
    ad.setFactors(2);
    ad.setMinLevel(2);
    row("role:app-admin");
    var d = service.forUserRoles("u");
    assertTrue(d.requireMfa());
    assertEquals(3, d.minLevel());
    assertEquals(2, d.factors());
    assertEquals(List.of("superadmin", "admin"), d.roles());
    var onlyLevel = service.forUserRoles("other");
    assertFalse(onlyLevel.requireMfa());
  }

  @Test
  void viewsOfEachScopeAndOfTheRoles() {
    row("global").setFactors(1);
    var g = service.view("global", null);
    assertEquals("global", g.scope());
    assertTrue(g.own().methods().get("EMAIL_CODE"));
    assertEquals(7, g.catalog().size());
    assertEquals("APP", service.view(" App ", "APP").code());
    assertEquals("c", service.view("client", "c").code());
    refused(() -> service.view("tenant", "x"));
    refused(() -> service.view("app", " "));
    refused(() -> service.view("client", null));
    assertEquals(404, refused(() -> service.view("app", "NONE")).getStatusCode().value());
    assertEquals(404, refused(() -> service.view("client", "none")).getStatusCode().value());
    var r = service.roles();
    assertEquals(3, r.size());
    assertNull(r.get(0).own().minLevel());
  }

  @Test
  void updatesAreValidatedAndAudited() {
    var setting =
        new MfaScopePolicyService.Setting(
            true, Map.of("TOTP", false, "EMAIL_CODE", false), 1, 1);
    var view = service.update("client", "c", setting);
    assertTrue(view.effective().requireMfa());
    assertFalse(view.effective().methods().get("EMAIL_CODE"));
    assertFalse(overrides.get("client:c").isEnabled());
    assertTrue(client.isRequireMfa());
    verify(audit).record(eq("MFA_POLICY_SET"), eq("MFA_POLICY"), eq("client:c"), eq("APP"), anyString());
    service.update("app", "APP", new MfaScopePolicyService.Setting(null, Map.of(), 2, null));
    assertEquals(2, stored.get("app:APP").getMinLevel());
    service.update(
        "global", null, new MfaScopePolicyService.Setting(true, Map.of("EMAIL_CODE", false), null, null));
    assertTrue(global.isGuardRequireMfa());
    assertFalse(global.isEmailMfaEnabled());

    refused(() -> service.update("client", "c", new MfaScopePolicyService.Setting(null, Map.of("X", true), null, null)));
    refused(() -> service.update("client", "c", new MfaScopePolicyService.Setting(null, Map.of("SMS_CODE", true), null, null)));
    refused(() -> service.update("client", "c", new MfaScopePolicyService.Setting(null, Map.of(), 0, null)));
    refused(() -> service.update("client", "c", new MfaScopePolicyService.Setting(null, Map.of(), null, 4)));
    refused(() -> service.update("tenant", "c", new MfaScopePolicyService.Setting(null, Map.of(), null, null)));
    // Nobody could meet these: no method left, or more factors than kinds of method.
    refused(
        () ->
            service.update(
                "client",
                "c",
                new MfaScopePolicyService.Setting(
                    null,
                    Map.of("WEBAUTHN_KEY", false, "WEBAUTHN_PLATFORM", false),
                    3,
                    null)));
    refused(
        () ->
            service.update(
                "client", "c", new MfaScopePolicyService.Setting(null, Map.of(), 3, 2)));
    assertEquals(1, MfaScopePolicyService.distinctKinds(List.of("WEBAUTHN_KEY", "WEBAUTHN_PLATFORM")));
    assertEquals(2, MfaScopePolicyService.distinctKinds(List.of("TOTP", "other")));
  }

  @Test
  void aChangeAboveMayNotLeaveAPeopleClientBelowWithoutAMethod() {
    // The client turned passkeys off; a machine client (client_credentials only) has no people.
    service.update(
        "client", "c", new MfaScopePolicyService.Setting(null, Map.of("WEBAUTHN_KEY", false, "WEBAUTHN_PLATFORM", false), null, null));
    var machine = new Client("m");
    machine.setApp(app);
    var grant = new es.construk.authserver.jpa.entity.client.ClientGrantType();
    grant.setGrantType("client_credentials");
    grant.setClient(machine);
    machine.getAllowedGrantTypes().add(grant);
    when(clients.findAll()).thenReturn(List.of(client, machine));
    when(clients.findByApp_Code("APP")).thenReturn(List.of(client, machine));
    assertFalse(MfaScopePolicyService.interactive(machine));
    assertTrue(MfaScopePolicyService.interactive(client));
    assertEquals(List.of(client), service.interactiveClients("app", "APP"));

    var global = refused(() -> service.update("global", null, new MfaScopePolicyService.Setting(null, Map.of(), 3, null)));
    assertTrue(global.getReason().contains("El cliente c"), global.getReason());
    refused(() -> service.update("app", "APP", new MfaScopePolicyService.Setting(null, Map.of(), 3, null)));
    var role = refused(() -> service.updateRole("superadmin", new MfaScopePolicyService.Setting(null, Map.of(), 3, null)));
    assertTrue(role.getReason().contains("rol"), role.getReason());
    // A level the client can still meet goes through (the mocks keep refused rows: no rollback).
    stored.remove("global");
    stored.remove("app:APP");
    service.updateRole("superadmin", new MfaScopePolicyService.Setting(null, Map.of(), 2, null));
    assertEquals(2, stored.get("role:superadmin").getMinLevel());
  }

  @Test
  void clearingReturnsAScopeToInheritance() {
    row("app:APP").setRequireMfa(true);
    var e = new EmailMfaOverride();
    e.setScopeKey("app:APP");
    overrides.put("app:APP", e);
    e.setEnabled(true);
    var limits = new SecurityPolicyEntity();
    limits.setRequireMfa(true);
    when(appLimits.findByApp(app)).thenReturn(Optional.of(limits));
    service.clear("app", "APP");
    assertFalse(stored.containsKey("app:APP"));
    assertFalse(overrides.containsKey("app:APP"));
    assertFalse(limits.isRequireMfa());

    row("client:c").setMinLevel(2);
    client.setRequireMfa(true);
    client.setMfaMethod("TOTP");
    var cl = new ClientSecurityPolicyEntity();
    cl.setRequireMfa(true);
    when(clientLimits.findById("c")).thenReturn(Optional.of(cl));
    service.clear("client", "c");
    assertFalse(stored.containsKey("client:c"));
    assertFalse(client.isRequireMfa());
    assertNull(client.getMfaMethod());
    assertNull(cl.getRequireMfa());
    verify(audit, times(2)).record(eq("MFA_POLICY_CLEARED"), any(), any(), any(), any());
    refused(() -> service.clear("global", null));
  }

  @Test
  void rolePoliciesOnlyTakeRequireLevelAndFactors() {
    refused(() -> service.updateRole("owner", new MfaScopePolicyService.Setting(true, Map.of(), null, null)));
    refused(() -> service.updateRole(null, new MfaScopePolicyService.Setting(true, Map.of(), null, null)));
    refused(
        () ->
            service.updateRole(
                "admin", new MfaScopePolicyService.Setting(null, Map.of("TOTP", true), null, null)));
    refused(() -> service.updateRole("admin", new MfaScopePolicyService.Setting(null, Map.of(), 9, null)));
    var after = service.updateRole(" Admin ", new MfaScopePolicyService.Setting(true, null, 2, 2));
    assertEquals(2, after.get(1).own().minLevel());
    service.updateRole("admin", new MfaScopePolicyService.Setting(null, Map.of(), null, null));
    assertFalse(stored.containsKey("role:admin"));
    verify(audit).record(eq("MFA_ROLE_POLICY_CLEARED"), any(), eq("role:admin"), any(), any());
  }

  @Test
  void theOldClientFieldsNeverLoosenAPolicySetInTheMfaView() {
    service.legacyClientFields("c", null, " ");
    service.legacyClientFields("c", false, null);
    assertTrue(stored.isEmpty(), "nothing to drop");
    // A fixed method becomes «only this one», as the migration did.
    service.legacyClientFields("c", true, "TOTP");
    var r = stored.get("client:c");
    assertTrue(r.getRequireMfa());
    assertEquals("TOTP", r.getMethodsOn());
    assertFalse(overrides.get("client:c").isEnabled());
    // Now the client has its own methods: the old fields can only ask for MFA.
    service.legacyClientFields("c", false, "EMAIL_CODE");
    assertTrue(r.getRequireMfa());
    assertEquals("TOTP", r.getMethodsOn());
    r.setRequireMfa(null);
    service.legacyClientFields("c", true, null);
    assertTrue(r.getRequireMfa());
    service.legacyClientFields("c", true, null);
    // Without own methods, «require» off drops an own requirement.
    var plain = row("client:d");
    plain.setRequireMfa(true);
    var d = new Client("d");
    d.setApp(null);
    when(clients.findById("d")).thenReturn(Optional.of(d));
    service.legacyClientFields("d", false, null);
    assertNull(plain.getRequireMfa());
    verify(audit, atLeast(3)).record(eq("MFA_POLICY_SET"), any(), anyString(), any(), anyString());
  }

  @Test
  void missingScopesAndOddValuesAreRefusedOrIgnored() {
    var none = new MfaScopePolicyService.Setting(null, null, null, null);
    refused(() -> service.update("app", null, none));
    refused(() -> service.update("app", " ", none));
    refused(() -> service.update("client", null, none));
    refused(() -> service.update("client", "", none));
    refused(() -> service.update("client", "c", new MfaScopePolicyService.Setting(null, Map.of(), 4, null)));
    refused(() -> service.update("client", "c", new MfaScopePolicyService.Setting(null, Map.of(), null, 0)));
    // A method left as null inherits; the mail toggle never goes into the method lists.
    var methods = new HashMap<String, Boolean>();
    methods.put("TOTP", null);
    methods.put(null, true);
    methods.put("WEBAUTHN_KEY", true);
    methods.put("EMAIL_CODE", true);
    service.update("client", "c", new MfaScopePolicyService.Setting(null, methods, null, null));
    var r = stored.get("client:c");
    assertEquals("WEBAUTHN_KEY", r.getMethodsOn());
    assertNull(r.getMethodsOff());
    assertTrue(new MfaScopePolicyService.Setting(null, null, null, null).isEmpty());
    assertFalse(new MfaScopePolicyService.Setting(null, null, null, 2).isEmpty());
    assertFalse(new MfaScopePolicyService.Setting(null, null, 2, null).isEmpty());
    assertFalse(new MfaScopePolicyService.Setting(null, Map.of("TOTP", true), null, null).isEmpty());
    assertFalse(new MfaScopePolicyService.Setting(false, null, null, null).isEmpty());
  }

  @Test
  void aLevelOrFactorsSetInTheMfaViewAlsoMakeTheClientManaged() {
    var level = row("client:c");
    level.setMinLevel(2);
    service.legacyClientFields("c", false, "TOTP");
    assertNull(level.getRequireMfa());
    assertNull(level.getMethodsOn());
    level.setMinLevel(null);
    level.setFactors(2);
    service.legacyClientFields("c", true, null);
    assertTrue(level.getRequireMfa());
    level.setFactors(null);
    level.setMethodsOn(null);
    level.setMethodsOff("TOTP");
    level.setRequireMfa(null);
    service.legacyClientFields("c", true, "EMAIL_CODE");
    assertTrue(level.getRequireMfa());
    assertEquals("TOTP", level.getMethodsOff());
  }

  @Test
  void theCatalogTellsLevelAndPhishingResistance() {
    var catalog = MfaScopePolicyService.catalog();
    var key = catalog.stream().filter(c -> c.id().equals("WEBAUTHN_KEY")).findFirst().orElseThrow();
    assertEquals(3, key.level());
    assertTrue(key.phishingResistant());
    assertFalse(catalog.stream().filter(c -> c.id().equals("PUSH")).findFirst().orElseThrow().available());
    assertEquals(MfaFactor.values().length, catalog.size());
  }
}
