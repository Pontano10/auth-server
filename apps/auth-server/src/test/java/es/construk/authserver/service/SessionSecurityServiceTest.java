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
    when(clients.findById("web")).thenReturn(Optional.of(client));
    when(clients.findById("loose")).thenReturn(Optional.of(new Client("loose")));
    when(clients.findById("missing")).thenReturn(Optional.empty());
    service = new SessionSecurityService(settings, apps, clients);
  }

  @Test
  void globalDefaultsAreTheServerDefaultsAndLevelIsL3() {
    var view = service.global();
    assertEquals(43_200, view.effectiveMaxSeconds());
    assertEquals(900, view.effectiveIdleSeconds());
    assertEquals("GLOBAL", view.maxSource());
    assertEquals("L3", view.level());
    assertNull(view.nextLevel());
    assertTrue(view.improvements().isEmpty());
    assertNull(view.ownMaxSeconds());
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
    assertEquals(1, client.warnings().size());
    assertTrue(client.warnings().get(0).contains("cliente"));
    var lax = service.updateApp("APP", new SessionSecurityUpdateRequest(172_800, 7_200));
    assertEquals("L1", lax.level());
    assertTrue(service.client("web").warnings().isEmpty());
    service.updateGlobal(new SessionSecurityUpdateRequest(43_200, 900));
    var weakApp = service.app("APP");
    assertEquals(1, weakApp.warnings().size());
    assertTrue(weakApp.warnings().get(0).contains("ajuste"));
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

  private static void assertBad(Runnable call) {
    assertEquals(400, assertThrows(ResponseStatusException.class, call::run).getStatusCode().value());
  }

  private static int notFound(Runnable call) {
    return assertThrows(ResponseStatusException.class, call::run).getStatusCode().value();
  }
}
