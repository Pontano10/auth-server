package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.EmailMfaOverride;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.EmailMfaOverrideRepository;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.*;
import org.springframework.web.server.ResponseStatusException;

class AdminEmailMfaServiceTest {
  EmailMfaOverrideRepository overrides = mock(EmailMfaOverrideRepository.class);
  AppRepository apps = mock(AppRepository.class);
  ClientRepository clients = mock(ClientRepository.class);
  AuditLogService audit = mock(AuditLogService.class);
  es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository global =
      mock(es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository.class);
  AdminEmailMfaService service = new AdminEmailMfaService(overrides, apps, clients, audit, global);

  @BeforeEach
  void setUp() {
    when(apps.findByCode("APP")).thenReturn(Optional.of(new App()));
    when(clients.existsById("cli")).thenReturn(true);
    when(overrides.findById(any())).thenReturn(Optional.empty());
  }

  @Test
  void savesAnAppAndAClientSwitchAndAuditsIt() {
    var a = service.upsert(new AdminEmailMfaService.Override("APP", "APP", false));
    assertEquals(new AdminEmailMfaService.Override("app", "APP", false), a);
    service.upsert(new AdminEmailMfaService.Override("client", "cli", true));
    verify(overrides, times(2)).save(any());
    verify(audit).record("EMAIL_MFA_SCOPE_SET", "EMAIL_MFA", "app:APP", null, "enabled=false");
  }

  @Test
  void rejectsUnknownScopesAndCodes() {
    for (var bad :
        List.of(
            new AdminEmailMfaService.Override("app", "NOPE", true),
            new AdminEmailMfaService.Override("client", "nope", true),
            new AdminEmailMfaService.Override("group", "x", true),
            new AdminEmailMfaService.Override(null, "x", true),
            new AdminEmailMfaService.Override("app", null, true),
            new AdminEmailMfaService.Override("app", " ", true),
            new AdminEmailMfaService.Override("app", "x".repeat(101), true))) {
      var ex = assertThrows(ResponseStatusException.class, () -> service.upsert(bad));
      assertEquals(400, ex.getStatusCode().value());
    }
    verify(overrides, never()).save(any());
  }

  @Test
  void listsSortedAndDeletesOnlyWhatExists() {
    var one = new EmailMfaOverride();
    one.setScopeKey("client:b");
    var two = new EmailMfaOverride();
    two.setScopeKey("app:A");
    two.setEnabled(true);
    when(overrides.findAll()).thenReturn(List.of(one, two));
    var rows = service.list();
    assertEquals("app", rows.get(0).scope());
    assertEquals("A", rows.get(0).code());
    assertEquals("client", rows.get(1).scope());

    assertEquals(
        404,
        assertThrows(ResponseStatusException.class, () -> service.delete("app", "APP"))
            .getStatusCode()
            .value());
    when(overrides.existsById("app:APP")).thenReturn(true);
    service.delete("app", "APP");
    verify(overrides).deleteById("app:APP");
    verify(audit).record("EMAIL_MFA_SCOPE_CLEARED", "EMAIL_MFA", "app:APP", null, null);
  }

  @Test
  void resolvesClientThenApplicationThenGlobal() {
    var app = new App();
    app.setCode("APP");
    var client = new es.construk.authserver.jpa.entity.Client("cli");
    client.setApp(app);
    when(clients.findById("cli")).thenReturn(Optional.of(client));
    var globalRow = new es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity();
    when(global.findById((short) 1)).thenReturn(Optional.of(globalRow));
    assertTrue(service.allowedFor("cli"), "global default allows the mailed code");
    globalRow.setEmailMfaEnabled(false);
    assertFalse(service.allowedFor("cli"));
    assertFalse(service.allowedFor("unknown"));

    var appRow = new EmailMfaOverride();
    appRow.setEnabled(true);
    when(overrides.findById("app:APP")).thenReturn(Optional.of(appRow));
    assertTrue(service.allowedFor("cli"), "the application beats the global default");

    var clientRow = new EmailMfaOverride();
    clientRow.setEnabled(false);
    when(overrides.findById("client:cli")).thenReturn(Optional.of(clientRow));
    assertFalse(service.allowedFor("cli"), "the client beats its application");

    when(global.findById((short) 1)).thenReturn(Optional.empty());
    when(clients.findById("none")).thenReturn(Optional.empty());
    assertTrue(service.allowedFor("none"), "without a global row the previous behaviour stays");
  }

  @Test
  void importReportsWhatChanged() {
    var in = new AdminEmailMfaService.Override("app", "APP", false);
    assertEquals("CREAR", service.importConfig(in));
    var row = new EmailMfaOverride();
    row.setEnabled(false);
    when(overrides.findById("app:APP")).thenReturn(Optional.of(row));
    assertEquals("SIN_CAMBIOS", service.importConfig(in));
    assertEquals("ACTUALIZAR", service.importConfig(new AdminEmailMfaService.Override("app", "APP", true)));
  }

  @Test
  void aClientWithoutAppFallsBackToTheGlobalSwitch() {
    var orphan = new es.construk.authserver.jpa.entity.Client();
    when(clients.findById("orphan")).thenReturn(Optional.of(orphan));
    var policy = new es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity();
    policy.setEmailMfaEnabled(false);
    when(global.findById((short) 1)).thenReturn(Optional.of(policy));
    assertFalse(service.allowedFor("orphan"));
    when(global.findById((short) 1)).thenReturn(Optional.empty());
    assertTrue(service.allowedFor("orphan"));
  }
}
