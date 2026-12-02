package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserProfile;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.OutboxDispatcher;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.sendmail.EmailRequest;
import es.construk.sendmail.EmailResult;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.*;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Identity mails follow the language chosen in the person's personal data: only English, only
 * Spanish, or both languages (the previous wording) when nothing was chosen.
 */
class LocalizedIdentityMailTest extends SecurityFlowTestSupport {
  @Autowired IdentityMailService notifications;
  @Autowired IdentityNotificationRepository records;
  @Autowired OutboxEventRepository events;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired UserProfileRepository profiles;
  @Autowired PlatformTransactionManager transactions;
  @Autowired JdbcTemplate jdbc;

  @BeforeEach
  void isolate() {
    events.deleteAll();
    records.deleteAll();
    reset(mail);
    when(mail.send(any())).thenReturn(EmailResult.success(250, "fixture", "accepted"));
  }

  /** Queues every kind of identity mail for a person with the given language and returns the subjects sent. */
  List<String> subjectsFor(String locale, String timeZone) throws Exception {
    var user = users.findById(fixture(false).user().getUserId()).orElseThrow();
    user.setEmailVerifiedAt(Instant.now());
    user.setVerifiedEmailVersion(user.getEmailVersion());
    user.setPasswordChangedAt(Instant.now().minus(Duration.ofDays(20)));
    user = users.save(user);
    var profile = new UserProfile(user.getUserId());
    profile.setLocale(locale);
    profile.setTimeZone(timeZone);
    profiles.save(profile);
    String id = user.getUserId(), email = user.getEmail();
    assertNotNull(notifications.createMfa(id, email, Instant.now().plusSeconds(120)));
    assertNotNull(notifications.createLoginCode(id, email, Instant.now().plusSeconds(300), null));
    var tx = new TransactionTemplate(transactions);
    tx.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    tx.executeWithoutResult(
        s -> {
          User u = users.findByUserIdForUpdate(id).orElseThrow();
          notifications.createVerification(u);
          notifications.createPasswordReset(u, UUID.randomUUID().toString(), Instant.now().plusSeconds(900));
          notifications.passwordChanged(u);
          notifications.factorEmailChanging(u);
          notifications.factorChanged(u);
          notifications.privilegeChanged(u, true);
          notifications.privilegeChanged(u, false);
          notifications.newSignIn(u, "Client", "agent", Instant.now());
          notifications.secondFactorFailed(u, "Client", "agent", Instant.now());
          assertTrue(notifications.passwordExpiring(u, "Client", Instant.now().plus(Duration.ofDays(5))));
        });
    jdbc.update("update identity_outbox set available_at='2000-01-01 00:00:00'");
    dispatcher.dispatch();
    var requests = ArgumentCaptor.forClass(EmailRequest.class);
    verify(mail, atLeast(1)).send(requests.capture());
    return requests.getAllValues().stream().map(EmailRequest::getSubject).toList();
  }

  @Test
  void englishSpeakersGetEveryNoticeOnlyInEnglish() throws Exception {
    var subjects = subjectsFor("en-GB", "Europe/London");
    assertTrue(subjects.containsAll(
        List.of(
            "Password recovered",
            "E-mail factor replaced",
            "Recovery or MFA factor changed",
            "Change to external sign-in",
            "External sign-in restored",
            "New sign-in to your account",
            "Sign-in attempt with your password",
            "Your password expires soon")),
        subjects::toString);
    assertTrue(subjects.stream().noneMatch(s -> s.contains(" / ")), subjects::toString);
    assertTrue(subjects.stream().noneMatch(s -> s.contains("contraseña")), subjects::toString);
  }

  @Test
  void spanishSpeakersGetEveryNoticeOnlyInSpanish() throws Exception {
    var subjects = subjectsFor("es-ES", "Europe/Madrid");
    assertTrue(subjects.containsAll(
        List.of(
            "Contraseña recuperada",
            "Reposición del factor por correo",
            "Cambio de acceso con cuentas externas",
            "Recuperas el acceso con cuentas externas",
            "Nuevo inicio de sesión en su cuenta",
            "Intento de acceso con su contraseña",
            "Su contraseña caduca pronto")),
        subjects::toString);
    assertTrue(subjects.stream().noneMatch(s -> s.contains("Your ")), subjects::toString);
  }

  @Test
  void withoutAChosenLanguageBilingualNoticesKeepBothLanguages() throws Exception {
    var subjects = subjectsFor(null, "Not/AZone");
    assertTrue(subjects.containsAll(
        List.of(
            "Su contraseña caduca pronto / Your password expires soon",
            "Intento de acceso con su contraseña / Sign-in attempt with your password",
            "Recuperas el acceso con cuentas externas / External sign-in restored")),
        subjects::toString);
  }

  @Test
  void codesAndLinksRefuseMalformedInputBeforeLookingAnythingUp() throws Exception {
    var user = users.findById(fixture(false).user().getUserId()).orElseThrow();
    String id = user.getUserId(), email = user.getEmail(), longText = "x".repeat(129);
    assertFalse(notifications.verifyLoginCode(null, id, "1"));
    assertFalse(notifications.verifyLoginCode("n", null, "1"));
    assertFalse(notifications.verifyLoginCode("n", id, null));
    assertFalse(notifications.verifyLoginCode("n", id, longText));
    assertFalse(notifications.verifyLoginCode("n", "no-such-user", "1"));
    var tx = new TransactionTemplate(transactions);
    tx.executeWithoutResult(
        s -> {
          User u = users.findByUserIdForUpdate(id).orElseThrow();
          assertFalse(notifications.verifyEmail(u, null, "1"));
          assertFalse(notifications.verifyEmail(u, "n", null));
          assertFalse(notifications.verifyEmail(u, "x".repeat(65), "1"));
          assertFalse(notifications.verifyEmail(u, "n", longText));
          assertFalse(notifications.verifyPasswordReset(u, null, "1"));
          assertFalse(notifications.verifyPasswordReset(u, "n", null));
          assertFalse(notifications.verifyPasswordReset(u, "x".repeat(65), "1"));
          assertFalse(notifications.verifyPasswordReset(u, "n", longText));
        });
    // The sign-in code by e-mail needs an enabled account with this verified address.
    var ok = Instant.now().plusSeconds(300);
    assertThrows(Exception.class, () -> notifications.createLoginCode(id, email, ok, null));
    user.setEmailVerifiedAt(Instant.now());
    user.setVerifiedEmailVersion(user.getEmailVersion());
    users.save(user);
    for (var refused :
        List.<org.junit.jupiter.api.function.Executable>of(
            () -> notifications.createLoginCode(id, "other@example.test", ok, null),
            () -> notifications.createLoginCode(id, email, null, null),
            () -> notifications.createLoginCode(id, email, Instant.now().minusSeconds(1), null),
            () -> notifications.createLoginCode(id, email, Instant.now().plusSeconds(3600), null)))
      assertThrows(Exception.class, refused);
    var disabled = users.findById(id).orElseThrow();
    disabled.setEnabled(false);
    users.save(disabled);
    assertThrows(Exception.class, () -> notifications.createLoginCode(id, email, ok, null));
    assertFalse(IdentityMailService.mailbox(null));
    assertFalse(IdentityMailService.mailbox("a\r@example.test"));
    assertFalse(IdentityMailService.mailbox("a\n@example.test"));
    assertFalse(IdentityMailService.mailbox("a".repeat(250) + "@example.test"));
  }
}
