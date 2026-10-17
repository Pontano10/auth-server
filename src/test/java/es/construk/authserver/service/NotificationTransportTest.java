package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.NotificationSessionLifecycle;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.service.mail.*;
import es.construk.sendmail.*;
import jakarta.servlet.http.HttpSessionBindingEvent;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

class NotificationTransportTest {
  final EmailClient client = mock(EmailClient.class);
  final MailNotifier transport = new MailNotifier(client);

  @Test
  void smtpAcceptanceSurvivesCleanupFailureAndDiagnosticsAreNotReturned() {
    when(client.send(any()))
        .thenReturn(
            EmailResult.success(250, "private-id", "private response")
                .withCleanupError(new IllegalStateException("private cleanup")));
    var result = transport.send("event", "a@example.test", "subject", "body");
    assertTrue(result.success());
    assertNull(result.code());
  }

  @Test
  void negativeResultsAndThrownFailuresAreClassifiedWithoutLeakingTheirContents() {
    when(client.send(any()))
        .thenReturn(
            null,
            EmailResult.failure(421, "private OTP and recipient"),
            EmailResult.failure(550, "private recipient"))
        .thenThrow(new IllegalStateException("private transport cause"))
        .thenThrow(new EmailValidationException("private request"));
    assertEquals("SMTP_NO_RESULT", transport.send("event", "a@example.test", "s", "b").code());
    assertEquals(
        OutboxStore.Result.retry("SMTP_UNAVAILABLE"),
        transport.send("event", "a@example.test", "s", "b"));
    assertEquals(
        OutboxStore.Result.dead("SMTP_REJECTED"),
        transport.send("event", "a@example.test", "s", "b"));
    assertEquals(
        OutboxStore.Result.retry("SMTP_UNAVAILABLE"),
        transport.send("event", "a@example.test", "s", "b"));
    assertEquals(
        OutboxStore.Result.dead("MAIL_INVALID"),
        transport.send("event", "a@example.test", "s", "b"));
    assertEquals(
        OutboxStore.Result.dead("MAIL_INVALID"),
        transport.send("event", "a@example.test", "s\r\nBcc: injected", "b"));
    verify(client, times(5)).send(any());
  }

  @Test
  void encryptionSeparatesEventsAndSigningKeysAndRejectsCorruption() {
    var encryption = new SecretEnvelope(Base64.getEncoder().encodeToString(new byte[32]));
    String context = "auth-server/identity-mail/v1/event";
    String a = encryption.seal("OTP", context), b = encryption.seal("OTP", context);
    assertNotEquals(a, b);
    assertEquals("OTP", encryption.open(a, context));
    assertThrows(
        IllegalStateException.class, () -> encryption.open(a, "auth-server/signing-key/v1"));
    assertThrows(IllegalStateException.class, () -> encryption.open(a, context + "other"));
    for (String bad : new String[] {null, "cleartext", "enc:v1:!", "enc:v1:AA=="})
      assertThrows(IllegalStateException.class, () -> encryption.open(bad, context));
    byte[] other = new byte[32];
    other[0] = 1;
    var wrong = new SecretEnvelope(Base64.getEncoder().encodeToString(other));
    assertThrows(IllegalStateException.class, () -> wrong.open(a, context));
    assertThrows(IllegalArgumentException.class, () -> new SecretEnvelope("!"));
    assertThrows(IllegalArgumentException.class, () -> new SecretEnvelope("AA=="));
  }

  @Test
  void servletRemovalAndReplacementCancelOnlyTheRemovedNotification() {
    var mail = mock(IdentityMailService.class);
    var listener = new NotificationSessionLifecycle.Listener(mail);
    var session = new MockHttpSession();
    listener.attributeRemoved(
        new HttpSessionBindingEvent(session, "flow.tx.mfa.notification", "old"));
    listener.attributeReplaced(
        new HttpSessionBindingEvent(session, MfaService.ATTR_NOTIFICATION, "replaced"));
    listener.attributeRemoved(new HttpSessionBindingEvent(session, "other", "private"));
    listener.attributeRemoved(
        new HttpSessionBindingEvent(session, MfaService.ATTR_NOTIFICATION, 1));
    verify(mail).cancel("old");
    verify(mail).cancel("replaced");
    doThrow(new IllegalStateException("private database details")).when(mail).cancel("failure");
    assertDoesNotThrow(
        () ->
            listener.attributeRemoved(
                new HttpSessionBindingEvent(session, MfaService.ATTR_NOTIFICATION, "failure")));
    verify(mail).cancel("failure");
    verifyNoMoreInteractions(mail);
  }
}
