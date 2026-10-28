package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OutboxProperties;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.OutboxDispatcher;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.sendmail.EmailResult;
import java.time.Instant;
import java.util.function.Consumer;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** Input guards and the "still worth sending?" check of the identity mail service. */
class IdentityMailGuardsTest extends SecurityFlowTestSupport {
  @Autowired IdentityMailService notifications;
  @Autowired IdentityNotificationRepository records;
  @Autowired OutboxEventRepository events;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired OutboxProperties settings;
  @Autowired PlatformTransactionManager transactions;
  @Autowired JdbcTemplate jdbc;

  @BeforeEach
  void isolate() {
    events.deleteAll();
    records.deleteAll();
    reset(mail);
    settings.setMaxAttempts(5);
    when(mail.send(any())).thenReturn(EmailResult.success(250, "fixture", "accepted"));
  }

  TransactionTemplate tx() {
    var tx = new TransactionTemplate(transactions);
    tx.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    return tx;
  }

  static void verify(User user, boolean on) {
    user.setEmailVerifiedAt(on ? Instant.now() : null);
    user.setVerifiedEmailVersion(on ? user.getEmailVersion() : null);
  }

  User verified(Fixture f) {
    var user = users.findById(f.user().getUserId()).orElseThrow();
    verify(user, true);
    return users.save(user);
  }

  void inTx(User user, Consumer<User> work) {
    tx().executeWithoutResult(s -> work.accept(users.findByUserIdForUpdate(user.getUserId()).orElseThrow()));
  }

  String deliver() {
    var row = records.findAll().getFirst();
    var event = events.findByEventKey(IdentityMailService.TYPE + ":" + row.getId()).orElseThrow();
    jdbc.update("update identity_outbox set available_at='2000-01-01 00:00:00' where id=?", event.getId());
    dispatcher.dispatch();
    return events.findByEventKey(IdentityMailService.TYPE + ":" + row.getId()).orElseThrow().getStatus();
  }

  @Test
  void mfaCodesRefuseDisabledUsersWrongAddressesAndBadExpiries() throws Exception {
    var f = fixture(false);
    String id = f.user().getUserId(), email = f.user().getEmail();
    var ok = Instant.now().plusSeconds(120);
    assertThrows(ResponseStatusException.class, () -> notifications.createMfa(id, "other@example.test", ok));
    assertThrows(ResponseStatusException.class, () -> notifications.createMfa(id, "not a mailbox", ok));
    assertThrows(ResponseStatusException.class, () -> notifications.createMfa(id, email, null));
    assertThrows(
        ResponseStatusException.class,
        () -> notifications.createMfa(id, email, Instant.now().minusSeconds(1)));
    assertThrows(
        ResponseStatusException.class,
        () -> notifications.createMfa(id, email, Instant.now().plusSeconds(600)));
    var user = users.findById(id).orElseThrow();
    user.setEnabled(false);
    users.save(user);
    assertThrows(ResponseStatusException.class, () -> notifications.createMfa(id, email, ok));
    assertThrows(ResponseStatusException.class, () -> notifications.createMfa("missing", email, ok));
    assertEquals(0, records.count());
  }

  void refused(User user, Consumer<User> setup, Consumer<User> call) {
    assertThrows(
        ResponseStatusException.class,
        () ->
            inTx(
                user,
                u -> {
                  setup.accept(u);
                  call.accept(u);
                }));
  }

  @Test
  void verificationAndResetCodesRefuseUnusableAccountsAndExpiries() throws Exception {
    var user = verified(fixture(false));
    var ok = Instant.now().plusSeconds(600);
    Consumer<User> none = u -> {};
    refused(user, none, u -> notifications.createPasswordReset(u, "r1", null));
    refused(user, none, u -> notifications.createPasswordReset(u, "r1", Instant.now().minusSeconds(1)));
    refused(user, none, u -> notifications.createPasswordReset(u, "r1", Instant.now().plusSeconds(7200)));
    refused(user, u -> verify(u, false), u -> notifications.createPasswordReset(u, "r1", ok));
    refused(user, u -> u.setEnabled(false), u -> notifications.createPasswordReset(u, "r1", ok));
    refused(user, u -> u.setEnabled(false), u -> notifications.createVerification(u));
    refused(user, u -> u.setEmail("not a mailbox"), u -> notifications.createPasswordReset(u, "r1", ok));
    refused(user, u -> u.setEmail("not a mailbox"), u -> notifications.createVerification(u));
    inTx(
        user,
        u -> {
          assertFalse(notifications.verifyEmail(u, null, "12345678"));
          assertFalse(notifications.verifyEmail(u, "x".repeat(65), "12345678"));
          assertFalse(notifications.verifyEmail(u, "id", null));
          assertFalse(notifications.verifyPasswordReset(u, null, "secret"));
          assertFalse(notifications.verifyPasswordReset(u, "id", "s".repeat(129)));
        });
    assertFalse(notifications.verifyMfa(null, "u", "123456"));
    assertFalse(notifications.verifyMfa("id", null, "123456"));
    assertFalse(notifications.verifyMfa("id", "u", "1".repeat(129)));
    assertEquals(0, records.count());
  }

  @ParameterizedTest
  @ValueSource(strings = {"password", "factor", "factor-email", "sign-in"})
  void noticesAreSentOnlyWhileTheAccountStillQualifies(String kind) throws Exception {
    for (String change : new String[] {"none", "disabled", "unverified", "address"}) {
      events.deleteAll();
      records.deleteAll();
      reset(mail);
      when(mail.send(any())).thenReturn(EmailResult.success(250, "fixture", "accepted"));
      var user = verified(fixture(false));
      inTx(
          user,
          u -> {
            switch (kind) {
              case "password" -> notifications.passwordChanged(u);
              case "factor" -> notifications.factorChanged(u);
              case "factor-email" -> notifications.factorEmailChanging(u);
              default -> notifications.newSignIn(u, "Client", "agent", Instant.now());
            }
          });
      assertEquals(1, records.count(), kind);
      var current = users.findById(user.getUserId()).orElseThrow();
      switch (change) {
        case "disabled" -> current.setEnabled(false);
        case "unverified" -> verify(current, false);
        case "address" -> current.setEmail("changed-" + java.util.UUID.randomUUID() + "@example.test");
        default -> {}
      }
      users.save(current);
      // The factor-email notice only needs an enabled account; the others need a current mailbox.
      boolean sends =
          change.equals("none") || (kind.equals("factor-email") && !change.equals("disabled"));
      assertEquals(sends ? "DELIVERED" : "SUPPRESSED", deliver(), kind + change);
    }
  }

  @Test
  void noticesAreSkippedWhenThereIsNoVerifiedMailbox() throws Exception {
    var user = users.findById(fixture(false).user().getUserId()).orElseThrow();
    verify(user, false);
    users.save(user);
    inTx(
        user,
        u -> {
          notifications.factorChanged(u);
          notifications.factorEmailChanging(u);
          notifications.newSignIn(u, "Client", "agent", Instant.now());
        });
    assertEquals(0, records.count());
    var disabled = verified(fixture(false));
    disabled.setEnabled(false);
    users.save(disabled);
    inTx(disabled, u -> notifications.newSignIn(u, "Client", "agent", Instant.now()));
    assertEquals(0, records.count());
  }
}
