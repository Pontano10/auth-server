package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.server.ResponseStatusException;

class MfaServiceTest {
  private final IdentityMailService mail = mock(IdentityMailService.class);
  private final MfaService service = new MfaService(mail, mock(CoordinateCardService.class), mock(TotpService.class));

  @org.junit.jupiter.api.BeforeEach
  void notificationStoreFixture() {
    when(mail.createMfa(anyString(), anyString(), any())).thenReturn("notification-id");
    when(mail.verifyMfa(eq("notification-id"), eq("user"), eq("123456"))).thenReturn(true, false);
  }

  @Test
  void emailCodeCanBeUsedOnlyOnce() {
    var session = new MockHttpSession();
    service.startChallenge(session, MfaMethod.EMAIL_CODE, "test@example.com", "user");
    String code = "123456";
    assertTrue(service.verify(session, code, "user"));
    assertFalse(service.verify(session, code, "user"));
  }

  @Test
  void failedAttemptsConsumeTheChallenge() {
    var session = new MockHttpSession();
    service.startChallenge(session, MfaMethod.EMAIL_CODE, "test@example.com", "user");
    for (int attempt = 0; attempt < 5; attempt++)
      assertFalse(service.verify(session, "bad", "user"));
    assertNull(service.currentChallenge(session));
  }

  @Test
  void resendHasACooldown() {
    var session = new MockHttpSession();
    service.startChallenge(session, MfaMethod.EMAIL_CODE, "test@example.com", "user");
    assertEquals(
        429,
        assertThrows(
                ResponseStatusException.class,
                () ->
                    service.startChallenge(
                        session, MfaMethod.EMAIL_CODE, "test@example.com", "user"))
            .getStatusCode()
            .value());
  }

  @Test
  void queueFailureDoesNotLeaveAVerifiableChallenge() throws Exception {
    doThrow(new IllegalStateException("Queue unavailable"))
        .when(mail)
        .createMfa(anyString(), anyString(), any());
    var session = new MockHttpSession();
    assertThrows(
        ResponseStatusException.class,
        () -> service.startChallenge(session, MfaMethod.EMAIL_CODE, "test@example.com", "user"));
    assertNull(service.currentChallenge(session));
  }

  @Test
  void expiredChallengeIsRejected() {
    var session = new MockHttpSession();
    service.startChallenge(session, MfaMethod.EMAIL_CODE, "test@example.com", "user");
    String code = "123456";
    session.setAttribute(MfaService.ATTR_EXP, Instant.now().minusSeconds(1));
    assertFalse(service.verify(session, code, "user"));
  }

  @Test
  void requiredMfaCannotUseNone() {
    assertThrows(
        ResponseStatusException.class,
        () -> service.startChallenge(new MockHttpSession(), MfaMethod.NONE, null, "user"));
  }
}
