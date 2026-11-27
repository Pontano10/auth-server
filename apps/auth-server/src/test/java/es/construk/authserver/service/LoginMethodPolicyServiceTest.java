package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.web.server.ResponseStatusException;

class LoginMethodPolicyServiceTest {
  static final String GOOGLE = "IDP:google";
  static final String GITHUB = "IDP:github";

  final Map<String, LoginMethodPolicyEntity> rowStore = new HashMap<>();
  final Map<String, EmailLoginOverride> emailStore = new HashMap<>();
  final LoginMethodPolicyRepository rows = mock(LoginMethodPolicyRepository.class);
  final EmailLoginOverrideRepository emails = mock(EmailLoginOverrideRepository.class);
  final GlobalSecurityPolicyRepository globals = mock(GlobalSecurityPolicyRepository.class);
  final IdentityProviderRepository providers = mock(IdentityProviderRepository.class);
  final AppRepository apps = mock(AppRepository.class);
  final ClientRepository clients = mock(ClientRepository.class);
  final PasskeyProperties passkeys = new PasskeyProperties();
  final BffPortalAdminProperties portal = new BffPortalAdminProperties();
  final AuditLogService audit = mock(AuditLogService.class);
  final GlobalSecurityPolicyEntity global = new GlobalSecurityPolicyEntity();
  final IdentityProvider google = provider("google", "Google");
  final IdentityProvider github = provider("github", "GitHub");
  final App app = new App();
  final App other = new App();
  final Client web = new Client("web");
  final Client mobile = new Client("mobile");
  final Client portalClient = new Client("portal-admin-bff");
  LoginMethodPolicyService service;

  static IdentityProvider provider(String slug, String name) {
    var p = new IdentityProvider();
    p.setSlug(slug);
    p.setName(name);
    p.setEnabled(true);
    return p;
  }

  @BeforeEach
  @SuppressWarnings("unchecked")
  void setUp() {
    when(rows.findById(anyString())).thenAnswer(i -> Optional.ofNullable(rowStore.get(i.getArgument(0, String.class))));
    when(rows.save(any())).thenAnswer(i -> {
      LoginMethodPolicyEntity e = i.getArgument(0);
      rowStore.put(e.getScopeKey(), e);
      return e;
    });
    when(rows.findAll()).thenAnswer(i -> new ArrayList<>(rowStore.values()));
    doAnswer(i -> rowStore.remove(i.getArgument(0, LoginMethodPolicyEntity.class).getScopeKey()))
        .when(rows).delete(any());
    when(emails.findById(anyString())).thenAnswer(i -> Optional.ofNullable(emailStore.get(i.getArgument(0, String.class))));
    when(emails.save(any())).thenAnswer(i -> {
      EmailLoginOverride e = i.getArgument(0);
      emailStore.put(e.getScopeKey(), e);
      return e;
    });
    doAnswer(i -> emailStore.remove(i.getArgument(0, EmailLoginOverride.class).getScopeKey()))
        .when(emails).delete(any());
    when(globals.findById((short) 1)).thenReturn(Optional.of(global));
    when(providers.findAll()).thenReturn(List.of(google, github));
    app.setCode("SHOP");
    other.setCode("ERP");
    web.setApp(app);
    mobile.setApp(app);
    portalClient.setApp(other);
    when(apps.findByCode("SHOP")).thenReturn(Optional.of(app));
    when(apps.findByCode("ERP")).thenReturn(Optional.of(other));
    for (Client c : List.of(web, mobile, portalClient))
      when(clients.findById(c.getClientId())).thenReturn(Optional.of(c));
    when(clients.findAll()).thenReturn(List.of(web, mobile, portalClient));
    when(clients.findByApp_Code("SHOP")).thenReturn(List.of(web, mobile));
    when(clients.findByApp_Code("ERP")).thenReturn(List.of(portalClient));
    passkeys.setEnabled(true);
    passkeys.setPasswordless(true);
    ObjectProvider<BffPortalAdminProperties> portalProvider = mock(ObjectProvider.class);
    when(portalProvider.getIfAvailable()).thenReturn(portal);
    service =
        new LoginMethodPolicyService(
            rows, emails, globals, providers, apps, clients, passkeys, portalProvider, audit);
  }

  static LoginMethodPolicyService.Setting setting(String defaultMethod, Object... pairs) {
    Map<String, Boolean> m = new HashMap<>();
    for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], (Boolean) pairs[i + 1]);
    return new LoginMethodPolicyService.Setting(m, defaultMethod);
  }

  @Test
  void withoutSettingsNothingChangesPasswordAndPasskeyOnly() {
    var r = service.forClient("web");
    assertEquals(List.of("PASSWORD", "PASSKEY"), r.allowed());
    assertEquals("PASSWORD", r.defaultMethod());
    assertEquals("DEFAULT", r.methodSources().get("PASSWORD"));
    assertEquals("GLOBAL", r.methodSources().get("EMAIL_CODE"));
    assertFalse(r.methods().get(GOOGLE));
  }

  @Test
  void legacyStorageStillCounts() {
    global.setEmailLoginEnabled(true);
    google.getAppCodes().add("SHOP");
    var r = service.forClient("web");
    assertTrue(r.allowed().containsAll(List.of("EMAIL_CODE", GOOGLE)));
    assertEquals("APP", r.methodSources().get(GOOGLE));
    assertFalse(service.forClient("portal-admin-bff").allowed().contains(GOOGLE));
    // Unknown clients offer nothing.
    assertFalse(service.allowed("nope", "PASSWORD"));
    assertFalse(service.allowed(null, "PASSWORD"));
  }

  @Test
  void clientWinsOverApplicationWhichWinsOverGlobal() {
    service.update("global", null, setting(null, GOOGLE, true, "EMAIL_CODE", false));
    assertTrue(service.forClient("portal-admin-bff").allowed().contains(GOOGLE));
    service.update("app", "SHOP", setting(GOOGLE, GOOGLE, true, "PASSWORD", false, GITHUB, true));
    assertTrue(google.getAppCodes().contains("SHOP"), "app «on» lives in the provider's list");
    var web1 = service.forClient("web");
    assertEquals(GOOGLE, web1.defaultMethod());
    assertEquals("APP", web1.defaultSource());
    assertFalse(web1.allowed().contains("PASSWORD"));
    service.update("client", "web", setting("PASSWORD", "PASSWORD", true, GOOGLE, false));
    var web2 = service.forClient("web");
    assertEquals(List.of("PASSWORD", "PASSKEY", GITHUB), web2.allowed());
    assertEquals("CLIENT", web2.methodSources().get(GOOGLE));
    assertEquals("PASSWORD", web2.defaultMethod());
    // The sibling client keeps the application's choice.
    assertEquals(GOOGLE, service.forClient("mobile").defaultMethod());
    var offer = service.offer("mobile");
    assertEquals(GOOGLE, offer.methods().get(0));
    assertEquals(List.of("google", "github"), offer.providers().stream().map(p -> p.slug()).toList());
    // Back to inheriting: the client follows the application again.
    service.clear("client", "web");
    assertEquals(GOOGLE, service.forClient("web").defaultMethod());
    service.clear("app", "SHOP");
    assertFalse(google.getAppCodes().contains("SHOP"));
    assertEquals("PASSWORD", service.forClient("web").defaultMethod());
  }

  @Test
  void emailCodeCanBeTurnedOnBelowAGlobalOff() {
    service.update("client", "web", setting(null, "EMAIL_CODE", true));
    assertTrue(emailStore.get("client:web").isEnabled());
    assertTrue(service.allowed("web", "EMAIL_CODE"));
    assertFalse(service.allowed("mobile", "EMAIL_CODE"));
    service.update("client", "web", setting(null));
    assertFalse(emailStore.containsKey("client:web"));
  }

  @Test
  void aScopeCannotTurnOnWhatTheServerDoesNotOffer() {
    passkeys.setPasswordless(false);
    assertEquals("UNAVAILABLE", service.forClient("web").methodSources().get("PASSKEY"));
    assertThrows(ResponseStatusException.class, () -> service.update("app", "SHOP", setting(null, "PASSKEY", true)));
    google.setEnabled(false);
    assertThrows(ResponseStatusException.class, () -> service.update("app", "SHOP", setting(null, GOOGLE, true)));
    assertThrows(ResponseStatusException.class, () -> service.update("app", "SHOP", setting(null, "QR", true)));
    assertThrows(ResponseStatusException.class, () -> service.update("app", "SHOP", setting("QR")));
    assertThrows(ResponseStatusException.class, () -> service.update("planet", null, setting(null)));
  }

  @Test
  void nobodyIsLeftWithoutAWayIn() {
    // The default must be one of the methods on.
    assertThrows(
        ResponseStatusException.class,
        () -> service.update("app", "SHOP", setting(GOOGLE, "PASSWORD", true)));
    // Every method off at the application.
    var ex =
        assertThrows(
            ResponseStatusException.class,
            () -> service.update("app", "SHOP", setting(null, "PASSWORD", false, "PASSKEY", false)));
    assertTrue(ex.getReason().contains("ningún método"));
    // The portal keeps a method an administrator can use.
    var portalEx =
        assertThrows(
            ResponseStatusException.class,
            () ->
                service.update(
                    "global", null, setting(GOOGLE, "PASSWORD", false, "PASSKEY", false, GOOGLE, true)));
    assertTrue(portalEx.getReason().contains("portal"));
  }

  @Test
  void aSessionIsReusedOnlyWhereItsMethodIsAccepted() {
    service.update("app", "SHOP", setting(GOOGLE, GOOGLE, true, "PASSWORD", false));
    var pwd = new AuthenticationEvidence(Instant.now(), List.of("pwd"), 0);
    var fed = new AuthenticationEvidence(Instant.now(), List.of("fed"), 0);
    var passkey = new AuthenticationEvidence(Instant.now(), List.of("hwk", "mfa", "hwk"), 0);
    var mail = new AuthenticationEvidence(Instant.now(), List.of("otp"), 0);
    assertFalse(service.sessionAllowed("web", pwd, null));
    assertTrue(service.sessionAllowed("portal-admin-bff", pwd, null));
    assertTrue(service.sessionAllowed("web", fed, "google"));
    assertFalse(service.sessionAllowed("web", fed, "github"));
    assertTrue(service.sessionAllowed("web", fed, null));
    assertFalse(service.sessionAllowed("portal-admin-bff", fed, null));
    assertTrue(service.sessionAllowed("web", passkey, null));
    assertFalse(service.sessionAllowed("web", mail, null));
    assertTrue(service.sessionAllowed("web", null, null));
    assertTrue(service.sessionAllowed("web", new AuthenticationEvidence(Instant.now(), List.of("x"), 0), null));
  }

  @Test
  void providerScreenAndDeletionKeepTheViewConsistent() {
    service.update("app", "SHOP", setting(null, GOOGLE, false));
    assertTrue(rowStore.get("app:SHOP").getMethodsOff().contains(GOOGLE));
    google.getAppCodes().add("SHOP");
    service.providerAppsChanged("google", java.util.Set.of("SHOP"));
    assertNull(rowStore.get("app:SHOP").getMethodsOff());
    assertTrue(service.allowed("web", GOOGLE));
    service.update("client", "web", setting(GOOGLE, GOOGLE, true));
    service.providerDeleted("google");
    assertNull(rowStore.get("client:web").getDefaultMethod());
    assertNull(rowStore.get("client:web").getMethodsOn());
  }

  @Test
  void viewsShowOwnInheritedAndEffectiveValues() {
    service.update("app", "SHOP", setting(null, "PASSKEY", false));
    var v = service.view("client", "web");
    assertTrue(v.own().methods().isEmpty());
    assertFalse(v.inherited().methods().get("PASSKEY"));
    assertEquals("APP", v.effective().methodSources().get("PASSKEY"));
    assertEquals(5, v.catalog().size());
    assertEquals("PASSWORD", service.view("global", null).effective().defaultMethod());
    assertEquals("SHOP", service.view("app", "SHOP").code());
    assertThrows(ResponseStatusException.class, () -> service.view("app", "NOPE"));
    assertThrows(ResponseStatusException.class, () -> service.view("client", ""));
    assertThrows(ResponseStatusException.class, () -> service.clear("global", null));
  }

  @Test
  void edgeInputsAreNormalisedOrRefused() {
    var map = new HashMap<String, Boolean>();
    map.put(null, true);
    map.put("PASSWORD", null);
    map.put("EMAIL_CODE", true);
    var in = new LoginMethodPolicyService.Setting(map, "  ");
    assertEquals(Map.of("EMAIL_CODE", true), in.methods());
    assertNull(in.defaultMethod());
    assertTrue(new LoginMethodPolicyService.Setting(null, " PASSWORD ").methods().isEmpty());
    assertEquals("PASSWORD", new LoginMethodPolicyService.Setting(null, " PASSWORD ").defaultMethod());
    // An unknown or missing client only sees the global values.
    assertEquals(service.forGlobal().allowed(), service.forClient(null).allowed());
    assertEquals(service.forGlobal().allowed(), service.forClient("ghost").allowed());
    assertThrows(ResponseStatusException.class, () -> service.view("app", " "));
    assertThrows(ResponseStatusException.class, () -> service.view("client", "ghost"));
    assertThrows(ResponseStatusException.class, () -> service.view("tenant", "x"));
    assertThrows(
        ResponseStatusException.class,
        () -> service.update("client", "web", setting(null, "NOPE", true)));
    assertThrows(
        ResponseStatusException.class,
        () -> service.update("client", "web", setting("NOPE", "PASSWORD", true)));
    // A client without an application inherits from the global level.
    var loose = new Client("loose");
    when(clients.findById("loose")).thenReturn(Optional.of(loose));
    assertEquals(service.forGlobal().allowed(), service.view("client", "loose").inherited().allowed());
    // Without the portal configured there is no portal guard.
    @SuppressWarnings("unchecked")
    ObjectProvider<BffPortalAdminProperties> none = mock(ObjectProvider.class);
    var unguarded =
        new LoginMethodPolicyService(rows, emails, globals, providers, apps, clients, passkeys, none, audit);
    unguarded.update("client", "portal-admin-bff", setting("EMAIL_CODE", "PASSWORD", false, "PASSKEY", false, "EMAIL_CODE", true));
    assertEquals(List.of("EMAIL_CODE"), unguarded.forClient("portal-admin-bff").allowed());
  }
}
