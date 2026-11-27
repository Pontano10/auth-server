package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.SessionSecurityUpdateRequest;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.SessionSecurityEntity;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.SessionSecurityRepository;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class SessionSecurityServiceTest {
  private final Map<String, SessionSecurityEntity> rows = new HashMap<>();
  private final SessionSecurityRepository settings = mock(SessionSecurityRepository.class);
  private final AppRepository apps = mock(AppRepository.class);
  private final ClientRepository clients = mock(ClientRepository.class);
  private final AuditLogService audit = mock(AuditLogService.class);
  private SessionSecurityService service;

  @BeforeEach
  void setUp() {
    when(settings.findById(anyString()))
        .thenAnswer(call -> Optional.ofNullable(rows.get(call.<String>getArgument(0))));
    when(settings.save(any()))
        .thenAnswer(
            call -> {
              SessionSecurityEntity row = call.getArgument(0);
              rows.put(row.getScopeId(), row);
              return row;
            });
    doAnswer(
            call -> {
              rows.remove(call.<String>getArgument(0));
              return null;
            })
        .when(settings)
        .deleteById(anyString());
    var app = new App();
    app.setCode("APP");
    when(apps.findByCode("APP")).thenReturn(Optional.of(app));
    when(apps.findByCode("OTHER")).thenReturn(Optional.empty());
    var client = new Client("web");
    client.setApp(app);
    client.setTokenLifetimesInherited(true);
    when(clients.findById("web")).thenReturn(Optional.of(client));
    var loose = new Client("loose");
    loose.setTokenLifetimesInherited(true);
    when(clients.findById("loose")).thenReturn(Optional.of(loose));
    when(clients.findById("missing")).thenReturn(Optional.empty());
    var properties = new es.construk.authserver.config.OidcProperties();
    service = new SessionSecurityService(settings, apps, clients, properties, audit);
  }

  @Test
  void globalDefaultsAreTheBalancedProfile() {
    var view = service.global();
    assertEquals(86_400, view.effectiveMaxSeconds());
    assertEquals(1_800, view.effectiveIdleSeconds());
    assertEquals("GLOBAL", view.maxSource());
    assertEquals("L2", view.level());
    assertEquals("L3", view.nextLevel());
    assertEquals(2, view.improvements().size());
    assertNull(view.ownMaxSeconds());
    assertEquals("BALANCED", view.profile());
    assertNull(view.ownProfile());
    assertEquals(86_400, view.effectiveAppMaxSeconds());
    assertEquals(1_800, view.effectiveAppIdleSeconds());
    assertEquals(300, view.effectiveAccessSeconds());
  }

  @Test
  void exportedSettingsKeepOwnNullsAndTheZeroForFollowingSingleSignOn() {
    assertEquals(new SessionSecurityUpdateRequest(86400, 1800, 0, 0, 300, null),
        service.exportSettings("global"));
    var own = new SessionSecurityEntity("client:web");
    own.setAppMaxSeconds(0);
    own.setAppIdleSeconds(600);
    rows.put(own.getScopeId(), own);
    assertEquals(new SessionSecurityUpdateRequest(null, null, 0, 600, null, null),
        service.exportSettings("client:web"));
    assertEquals(new SessionSecurityUpdateRequest(null, null, null, null, null, null),
        service.exportSettings("app:APP"));
    assertEquals(new SessionSecurityUpdateRequest(43200, 900, 0, 0, 300, null),
        service.normalizeSettings(new SessionSecurityUpdateRequest(null, null, null, null, null,
            "HIGH_SECURITY")));
  }

  @Test
  void clientWinsThenApplicationThenGlobalAndEachValueIsResolvedAlone() {
    service.updateGlobal(new SessionSecurityUpdateRequest(86_400, 1_800));
    service.updateApp("APP", new SessionSecurityUpdateRequest(43_200, null));
    service.updateClient("web", new SessionSecurityUpdateRequest(null, 600));
    var view = service.client("web");
    assertEquals(43_200, view.effectiveMaxSeconds());
    assertEquals("APP", view.maxSource());
    assertEquals(600, view.effectiveIdleSeconds());
    assertEquals("CLIENT", view.idleSource());
    assertEquals(600, view.ownIdleSeconds());
    assertEquals("L3", view.level());
    assertEquals(new SessionSecurityService.EffectiveSession(43_200, 600), service.effectiveFor("web"));
    assertEquals(
        new SessionSecurityService.EffectiveSession(86_400, 1_800), service.effectiveFor("loose"));
    var app = service.app("APP");
    assertEquals(1_800, app.effectiveIdleSeconds());
    assertEquals("GLOBAL", app.idleSource());
  }

  @Test
  void laxerLevelWarnsAndListsTheChangesToRaiseIt() {
    service.updateApp("APP", new SessionSecurityUpdateRequest(43_200, 900));
    var client = service.updateClient("web", new SessionSecurityUpdateRequest(172_800, 7_200));
    assertEquals("L1", client.level());
    assertEquals("L2", client.nextLevel());
    assertEquals(2, client.improvements().size());
    assertTrue(client.improvements().get(0).contains("2 días"));
    assertTrue(client.improvements().get(1).contains("2 h"));
    assertEquals(1, below(client));
    assertTrue(client.warnings().stream().anyMatch(w -> w.contains("cliente")));
    var lax = service.updateApp("APP", new SessionSecurityUpdateRequest(172_800, 7_200));
    assertEquals("L1", lax.level());
    assertEquals(0, below(service.client("web")));
    service.updateGlobal(new SessionSecurityUpdateRequest(43_200, 900));
    var weakApp = service.app("APP");
    assertEquals(1, below(weakApp));
    assertTrue(weakApp.warnings().stream().anyMatch(w -> w.contains("ajuste")));
  }

  @Test
  void clientWithoutApplicationInheritsGlobalAndSessionsBeyondThirtyDaysHaveNoLevel() {
    service.updateGlobal(new SessionSecurityUpdateRequest(2_592_000, 2_592_000));
    assertEquals("L1", service.client("loose").level());
    var none = SessionSecurityLevels.rank(2_592_001, 60);
    assertEquals(0, none);
    assertEquals("L1", SessionSecurityLevels.name(1));
    assertEquals(1, SessionSecurityLevels.improvements(2_592_001, 60).size());
    assertTrue(SessionSecurityLevels.improvements(43_200, 900).isEmpty());
    assertEquals("90 s", SessionSecurityLevels.duration(90));
    assertEquals("1 día", SessionSecurityLevels.duration(86_400));
    assertEquals("5 min", SessionSecurityLevels.duration(300));
  }

  @Test
  void clearingBothValuesRemovesTheOverrideAndInvalidInputIsRejected() {
    service.updateApp("APP", new SessionSecurityUpdateRequest(3_600, 600));
    assertTrue(rows.containsKey("app:APP"));
    service.updateApp("APP", new SessionSecurityUpdateRequest(null, null));
    assertFalse(rows.containsKey("app:APP"));
    assertBad(() -> service.updateGlobal(new SessionSecurityUpdateRequest(3_600, null)));
    assertBad(() -> service.updateGlobal(new SessionSecurityUpdateRequest(null, 600)));
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(59, null)));
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(null, 2_592_001)));
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(600, 3_600)));
    assertEquals(404, notFound(() -> service.app("OTHER")));
    assertEquals(404, notFound(() -> service.updateApp("OTHER", new SessionSecurityUpdateRequest(1_000, 100))));
    assertEquals(404, notFound(() -> service.client("missing")));
  }

  @Test
  void exceededChecksTheClientsOwnMaximumAndInactivity() {
    service.updateClient("web", new SessionSecurityUpdateRequest(3_600, 600));
    var now = java.time.Instant.parse("2026-10-27T12:00:00Z");
    assertFalse(service.exceeded("web", now.minusSeconds(3_000), now.minusSeconds(100), now));
    assertTrue(service.exceeded("web", now.minusSeconds(3_700), now.minusSeconds(100), now));
    assertTrue(service.exceeded("web", now.minusSeconds(3_000), now.minusSeconds(700), now));
    assertFalse(service.exceeded("web", null, null, now));
    assertFalse(service.exceeded("unknown", now.minusSeconds(3_700), now.minusSeconds(700), now));
    assertTrue(service.exceeded("unknown", now.minusSeconds(90_000), now.minusSeconds(100), now));
  }

  @Test
  void aLoweredServerCeilingStillWarns() {
    var properties = new es.construk.authserver.config.OidcProperties();
    properties.setOpSessionMaxLifetimeSeconds(3_600);
    var capped = new SessionSecurityService(settings, apps, clients, properties, audit);
    var view = capped.updateGlobal(new SessionSecurityUpdateRequest(172_800, 7_200));
    assertEquals(172_800, view.effectiveMaxSeconds());
    assertEquals(3_600, view.enforcedMaxSeconds());
    assertEquals(1, view.warnings().size());
    assertTrue(view.warnings().get(0).contains("OIDC_OP_SESSION_MAX_LIFETIME_SECONDS"));
    var uncapped = service.updateGlobal(new SessionSecurityUpdateRequest(172_800, 7_200));
    assertEquals(172_800, uncapped.enforcedMaxSeconds());
    assertEquals(0, uncapped.warnings().size());
  }

  @Test
  void everyChangeIsAudited() {
    service.updateGlobal(new SessionSecurityUpdateRequest(43_200, 900));
    service.updateApp("APP", new SessionSecurityUpdateRequest(3_600, null));
    service.updateClient("web", new SessionSecurityUpdateRequest(null, 600));
    service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, null, null, null, "mobile_app"));
    String rest = ";appMax=null;appIdle=null;access=null";
    verify(audit).record("UPDATE_SESSION_SECURITY", "GLOBAL", "global", null, "max=43200;idle=900" + rest);
    verify(audit).record("UPDATE_SESSION_SECURITY", "APP", "APP", "APP", "max=3600;idle=null" + rest);
    verify(audit).record("UPDATE_SESSION_SECURITY", "CLIENT", "web", "APP", "max=null;idle=600" + rest);
    verify(audit)
        .record(
            "UPDATE_SESSION_SECURITY",
            "APP",
            "APP",
            "APP",
            "profile=MOBILE_APP;max=43200;idle=900;appMax=7776000;appIdle=2592000;access=300");
  }

  @Test
  void aProfileFillsTheFiveValuesAndEachLevelCanStillChangeOne() {
    var high = service.updateGlobal(new SessionSecurityUpdateRequest(null, null, null, null, null, "HIGH_SECURITY"));
    assertEquals("HIGH_SECURITY", high.profile());
    assertEquals("HIGH_SECURITY", high.ownProfile());
    assertEquals("L3", high.level());
    var mobile =
        service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, null, null, null, "MOBILE_APP"));
    assertEquals("MOBILE_APP", mobile.profile());
    assertEquals(7_776_000, mobile.effectiveAppMaxSeconds());
    assertEquals(2_592_000, mobile.effectiveAppIdleSeconds());
    assertEquals("L1", mobile.level());
    assertTrue(mobile.warnings().stream().anyMatch(w -> w.contains("dura más que el inicio único")));
    assertTrue(mobile.improvements().stream().anyMatch(w -> w.contains("sesión de la aplicación")));
    // A client changes only the access token: the rest is still the application's.
    var client = service.updateClient("web", new SessionSecurityUpdateRequest(null, null, null, null, 600, null));
    assertEquals("CUSTOM", client.profile());
    assertEquals("CUSTOM", client.ownProfile());
    assertEquals("CLIENT", client.accessSource());
    assertEquals("APP", client.appMaxSource());
    assertEquals(600, client.effectiveAccessSeconds());
    var lifetimes = service.tokenLifetimes(clients.findById("web").orElseThrow());
    assertEquals(new SessionSecurityService.TokenLifetimes(600, 600, 7_776_000, 2_592_000), lifetimes);
    var web = clients.findById("web").orElseThrow();
    assertEquals(600, web.getAccessTokenTtl());
    assertEquals(7_776_000, web.getRefreshTokenTtl());
    assertEquals("REMEMBER_ME",
        service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, null, null, null, "remember_me")).ownProfile());
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, null, null, null, "NOPE")));
  }

  @Test
  void theApplicationSessionFollowsSingleSignOnAndTheRulesAreChecked() {
    var same = service.updateGlobal(new SessionSecurityUpdateRequest(3_600, 600, 0, 0, 300, "custom"));
    assertEquals(3_600, same.effectiveAppMaxSeconds());
    assertEquals(600, same.effectiveAppIdleSeconds());
    assertEquals("CUSTOM", same.profile());
    // access > application inactivity
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, null, 120, 300, null)));
    // application inactivity > application lifetime
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, 3_600, 7_200, null, null)));
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, 7_776_001, null, null, null)));
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, null, null, 30, null)));
    assertBad(() -> service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, null, null, 86_401, null)));
    assertBad(() -> service.updateApp("APP", null));
    // Inactivity of the app session never exceeds its lifetime at runtime.
    var capped = service.updateApp("APP", new SessionSecurityUpdateRequest(null, null, 900, 0, null, null));
    assertEquals(600, capped.effectiveAppIdleSeconds());
    assertFalse(rows.get("app:APP").getAppMaxSeconds() == null);
  }

  @Test
  void aClientFromBeforeTheProfilesKeepsItsLifetimesUntilSavedHere() {
    var app = new App();
    app.setCode("APP");
    var old = new Client("old");
    old.setApp(app);
    old.setAccessTokenTtl(900);
    old.setIdTokenTtl(600);
    old.setRefreshTokenTtl(2_592_000);
    when(clients.findById("old")).thenReturn(Optional.of(old));
    assertEquals(
        new SessionSecurityService.TokenLifetimes(900, 600, 2_592_000, 2_592_000),
        service.tokenLifetimes(old));
    var view = service.client("old");
    assertTrue(view.legacyTokenLifetimes());
    assertEquals("CUSTOM", view.profile());
    assertEquals("CLIENT", view.accessSource());
    assertEquals("L1", view.level());
    assertTrue(view.warnings().stream().anyMatch(w -> w.contains("Personalizado")));
    assertFalse(view.machine());
    var saved = service.updateClient("old", new SessionSecurityUpdateRequest(null, null));
    assertFalse(saved.legacyTokenLifetimes());
    assertTrue(old.isTokenLifetimesInherited());
    assertEquals("BALANCED", saved.profile());
    assertEquals(300, old.getAccessTokenTtl());
    assertEquals(300, old.getIdTokenTtl());
    assertEquals(86_400, old.getRefreshTokenTtl());
  }

  @Test
  void aMachineClientAndTheJwtCeilingAreReported() {
    var properties = new es.construk.authserver.config.OidcProperties();
    properties.setAccessTokenFormat(es.construk.authserver.data.internal.AccessTokenFormat.JWT);
    var jwt = new SessionSecurityService(settings, apps, clients, properties, audit);
    var machine = new Client("machine");
    machine.setTokenLifetimesInherited(true);
    var grant = new es.construk.authserver.jpa.entity.client.ClientGrantType();
    grant.setGrantType("client_credentials");
    machine.getAllowedGrantTypes().add(grant);
    when(clients.findById("machine")).thenReturn(Optional.of(machine));
    var view = jwt.updateClient("machine", new SessionSecurityUpdateRequest(null, null, null, null, 900, null));
    assertTrue(view.machine());
    assertEquals(900, view.effectiveAccessSeconds());
    assertEquals(300, view.enforcedAccessSeconds());
    assertTrue(view.warnings().stream().anyMatch(w -> w.contains("OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS")));
    assertEquals(1, SessionSecurityLevels.appRank(7_776_000, 60));
    assertEquals(0, SessionSecurityLevels.appRank(7_776_001, 60));
  }

  private static long below(es.construk.authserver.data.response.SessionSecurityResponse view) {
    return view.warnings().stream().filter(w -> w.contains("por debajo de")).count();
  }

  private static void assertBad(Runnable call) {
    assertEquals(400, assertThrows(ResponseStatusException.class, call::run).getStatusCode().value());
  }

  private static int notFound(Runnable call) {
    return assertThrows(ResponseStatusException.class, call::run).getStatusCode().value();
  }
}
