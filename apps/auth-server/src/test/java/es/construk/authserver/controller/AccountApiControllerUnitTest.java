package es.construk.authserver.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.PhotoRequest;
import es.construk.authserver.service.AccountAccessService;
import es.construk.authserver.service.AdminConsentService;
import es.construk.authserver.service.AdminSessionService;
import es.construk.authserver.service.AdminUserQueryService;
import es.construk.authserver.service.AuthorizationRevocationService;
import es.construk.authserver.service.PersonalDataService;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.web.server.ResponseStatusException;

/** Bordes de la API de cuenta (P2.27) que no dependen del intercambio de tokens. */
class AccountApiControllerUnitTest {
  private final AccountAccessService access = mock(AccountAccessService.class);
  private final PersonalDataService personalData = mock(PersonalDataService.class);
  private final AdminSessionService sessions = mock(AdminSessionService.class);
  private final AuthorizationRevocationService revocations =
      mock(AuthorizationRevocationService.class);
  private final AdminConsentService consents = mock(AdminConsentService.class);
  private final AccountApiController controller =
      new AccountApiController(
          access,
          mock(AdminUserQueryService.class),
          personalData,
          sessions,
          revocations,
          consents);
  private final TestingAuthenticationToken auth = new TestingAuthenticationToken("p", "c");

  @Test
  void withoutAPersonEveryCallIs401AndTouchesNothing() {
    var e = assertThrows(ResponseStatusException.class, () -> controller.profile(auth));
    assertEquals(401, e.getStatusCode().value());
    assertThrows(ResponseStatusException.class, () -> controller.revokeSession("s", auth));
    verifyNoInteractions(personalData, revocations);
  }

  @Test
  void aPhotoThatIsNotBase64IsRefusedBeforeSaving() {
    when(access.userId(auth)).thenReturn("user-1");
    var e =
        assertThrows(
            ResponseStatusException.class,
            () -> controller.setPhoto(new PhotoRequest("not*base64"), auth));
    assertEquals(400, e.getStatusCode().value());
    assertEquals("invalid_photo", e.getReason());
    verify(personalData, never()).setPhoto(any(), any());
  }

  @Test
  void anotherAppsConsentIsNotFoundAndKept() {
    when(access.userId(auth)).thenReturn("user-1");
    when(access.appCode(auth)).thenReturn("SHOP");
    when(access.belongsToApp("other-app-client", "SHOP")).thenReturn(false);
    var e =
        assertThrows(
            ResponseStatusException.class, () -> controller.revokeConsent("other-app-client", auth));
    assertEquals(404, e.getStatusCode().value());
    verify(consents, never()).revokeConsent(any(), any());
  }

  @Test
  void sessionsWithoutABearerHaveNoCurrentOne() {
    when(access.userId(auth)).thenReturn("user-1");
    controller.sessions(0, 20, auth);
    verify(sessions).currentSession(null);
    verify(sessions).devices(eq("user-1"), eq(0), eq(20), any());
  }
}
