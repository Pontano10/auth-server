package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.EmailLoginOverride;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.EmailLoginOverrideRepository;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.*;
import org.springframework.web.server.ResponseStatusException;

class AdminEmailLoginServiceTest {
  EmailLoginOverrideRepository overrides = mock(EmailLoginOverrideRepository.class);
  AppRepository apps = mock(AppRepository.class);
  ClientRepository clients = mock(ClientRepository.class);
  AuditLogService audit = mock(AuditLogService.class);
  AdminEmailLoginService service = new AdminEmailLoginService(overrides, apps, clients, audit);

  @BeforeEach
  void setUp() {
    when(apps.findByCode("APP")).thenReturn(Optional.of(new App()));
    when(clients.existsById("cli")).thenReturn(true);
    when(overrides.findById(any())).thenReturn(Optional.empty());
  }

  @Test
  void savesAnAppAndAClientSwitchAndAuditsIt() {
    var a = service.upsert(new AdminEmailLoginService.Override("APP", "APP", false));
    assertEquals(new AdminEmailLoginService.Override("app", "APP", false), a);
    service.upsert(new AdminEmailLoginService.Override("client", "cli", true));
    verify(overrides, times(2)).save(any());
    verify(audit).record("EMAIL_LOGIN_SCOPE_SET", "EMAIL_LOGIN", "app:APP", null, "enabled=false");
  }

  @Test
  void rejectsUnknownScopesAndCodes() {
    for (var bad :
        List.of(
            new AdminEmailLoginService.Override("app", "NOPE", true),
            new AdminEmailLoginService.Override("client", "nope", true),
            new AdminEmailLoginService.Override("group", "x", true),
            new AdminEmailLoginService.Override(null, "x", true),
            new AdminEmailLoginService.Override("app", " ", true),
            new AdminEmailLoginService.Override("app", "x".repeat(101), true))) {
      var ex = assertThrows(ResponseStatusException.class, () -> service.upsert(bad));
      assertEquals(400, ex.getStatusCode().value());
    }
    verify(overrides, never()).save(any());
  }

  @Test
  void listsSortedAndDeletesOnlyWhatExists() {
    var one = new EmailLoginOverride();
    one.setScopeKey("client:b");
    var two = new EmailLoginOverride();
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
    verify(audit).record("EMAIL_LOGIN_SCOPE_CLEARED", "EMAIL_LOGIN", "app:APP", null, null);
  }
}
