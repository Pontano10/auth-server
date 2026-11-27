package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OutboxProperties;
import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.*;
import es.construk.authserver.service.*;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.sendmail.*;
import es.construk.authserver.web.PreAuthContext;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.transaction.*;
import org.springframework.transaction.support.*;

class IdentityNotificationTest extends SecurityFlowTestSupport {
  @Autowired IdentityMailService notifications;
  @Autowired IdentityNotificationRepository records;
  @Autowired OutboxEventRepository events;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired OutboxProperties settings;
  @Autowired SecretEnvelope envelope;
  @Autowired MfaService mfa;
  @Autowired AccountSecurityService security;
  @Autowired SecurityPolicyRepository policies;
  @Autowired PlatformTransactionManager transactions;
  @Autowired JdbcTemplate jdbc;
  @Autowired es.construk.authserver.jpa.repository.AppRepository appRepository;

  @BeforeEach
  void isolateNotifications() {
    events.deleteAll();
    records.deleteAll();
    reset(mail);
    settings.setMaxAttempts(5);
    settings.setRetrySeconds(30);
    when(mail.send(any()))
        .thenAnswer(
            i -> {
              assertFalse(TransactionSynchronizationManager.isActualTransactionActive());
              return EmailResult.success(250, "fixture", "accepted");
            });
  }

  String queued(Fixture f) {
    return notifications.createMfa(
        f.user().getUserId(), f.user().getEmail(), Instant.now().plusSeconds(179));
  }

  OutboxEvent event(String id) {
    return events.findByEventKey(IdentityMailService.TYPE + ":" + id).orElseThrow();
  }

  String code(String id) {
    String value = event(id).getPayload();
    String clear =
        envelope.open(
            value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
    var matcher = java.util.regex.Pattern.compile("(\\d{6})</strong>").matcher(clear);
    assertTrue(matcher.find());
    return matcher.group(1);
  }

  void due(String id) {
    jdbc.update(
        "update identity_outbox set available_at='2000-01-01 00:00:00' where id=?",
        event(id).getId());
  }

  TransactionTemplate tx() {
    var tx = new TransactionTemplate(transactions);
    tx.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    return tx;
  }

  String clear(String id) {
    String value = event(id).getPayload();
    return envelope.open(
        value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
  }

  @Test
  void signInMailIsBrandedWithTheAppOfTheOriginClientAndFallsBackToTheDefault() throws Exception {
    var f = fixture(false);
    var app = f.client().getApp();
    app.setBrandingTitle("Mi Marca");
    app.setBrandingColor("#112233");
    appRepository.save(app);

    var branded = new MockHttpSession();
    branded.setAttribute(PreAuthContext.ORIGIN_CLIENT, f.client().getClientId());
    mfa.startChallenge(branded, MfaMethod.EMAIL_CODE, f.user().getEmail(), f.user().getUserId());
    String clear = clear((String) branded.getAttribute(MfaService.ATTR_NOTIFICATION));
    assertTrue(clear.contains("de inicio de sesión de Mi Marca\""), clear);
    assertTrue(clear.contains("border-top:4px solid #112233"), clear);

    var unknown = new MockHttpSession();
    unknown.setAttribute(PreAuthContext.ORIGIN_CLIENT, "no-such-client");
    mfa.startChallenge(unknown, MfaMethod.EMAIL_CODE, f.user().getEmail(), f.user().getUserId());
    String plain = clear((String) unknown.getAttribute(MfaService.ATTR_NOTIFICATION));
    assertTrue(plain.contains("de inicio de sesión de construk.es\""), plain);
    assertFalse(plain.contains("border-top"));
  }

  @Test
  void queueIsEncryptedAndDoesNotCallSmtpOrKeepOtpInTheSession() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    var challenge =
        mfa.startChallenge(
            session, MfaMethod.EMAIL_CODE, f.user().getEmail(), f.user().getUserId());
    String id = (String) session.getAttribute(MfaService.ATTR_NOTIFICATION);
    var row = records.findById(id).orElseThrow();
    assertEquals(challenge.getExpEpoch(), row.getExpiresAt().getEpochSecond());
    assertEquals(64, row.getCredentialDigest().length());
    assertNull(session.getAttribute("mfa.code"));
    assertTrue(event(id).isEraseOnCompletion());
    assertFalse(event(id).getPayload().contains(f.user().getEmail()));
    assertFalse(event(id).getPayload().contains("<h2"));
    assertFalse(event(id).getPayload().contains(code(id)));
    verifyNoInteractions(mail);
  }

  @Test
  void rollbackRemovesChallengeAndOutboxTogether() throws Exception {
    var f = fixture(false);
    String[] id = new String[1];
    tx().executeWithoutResult(
            status -> {
              id[0] = queued(f);
              status.setRollbackOnly();
            });
    assertFalse(records.existsById(id[0]));
    assertEquals(0, events.count());
    verifyNoInteractions(mail);
  }

  @Test
  void successfulDeliveryErasesPayloadAndTheCodeIsConsumedExactlyOnce() throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    due(id);
    dispatcher.dispatch();
    assertEquals("DELIVERED", event(id).getStatus());
    assertEquals("", event(id).getPayload());
    assertTrue(notifications.verifyMfa(id, f.user().getUserId(), otp));
    assertFalse(notifications.verifyMfa(id, f.user().getUserId(), otp));
    dispatcher.dispatch();
    verify(mail).send(any());
  }

  @Test
  void retryKeepsTheSameCredentialExpiryAndCorrelationHeader() throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    Instant expires = records.findById(id).orElseThrow().getExpiresAt();
    when(mail.send(any()))
        .thenReturn(
            EmailResult.failure(421, "private diagnostics"), EmailResult.success("ok", "accepted"));
    due(id);
    dispatcher.dispatch();
    assertEquals("PENDING", event(id).getStatus());
    assertEquals(1, event(id).getAttempts());
    assertEquals(otp, code(id));
    due(id);
    dispatcher.dispatch();
    assertEquals("DELIVERED", event(id).getStatus());
    assertEquals(expires, records.findById(id).orElseThrow().getExpiresAt());
    var requests = org.mockito.ArgumentCaptor.forClass(EmailRequest.class);
    verify(mail, times(2)).send(requests.capture());
    assertEquals(
        requests.getAllValues().get(0).getHeaders(), requests.getAllValues().get(1).getHeaders());
    assertEquals(id, requests.getValue().getHeaders().get("X-Identity-Event"));
    assertNull(requests.getValue().getTrackingOptions());
    assertTrue(requests.getValue().getAttachments().isEmpty());
  }

  @Test
  void smtpRejectionAndExhaustedNetworkRetriesEraseSecretPayloads() throws Exception {
    var f = fixture(false);
    String rejected = queued(f);
    when(mail.send(any())).thenReturn(EmailResult.failure(550, "private diagnostics"));
    due(rejected);
    dispatcher.dispatch();
    assertEquals("DEAD", event(rejected).getStatus());
    assertEquals("SMTP_REJECTED", event(rejected).getLastError());
    assertEquals("", event(rejected).getPayload());
    String unavailable = queued(f);
    settings.setMaxAttempts(2);
    when(mail.send(any())).thenReturn(EmailResult.failure("network error"));
    due(unavailable);
    dispatcher.dispatch();
    assertEquals("PENDING", event(unavailable).getStatus());
    due(unavailable);
    dispatcher.dispatch();
    assertEquals("DEAD", event(unavailable).getStatus());
    assertEquals(2, event(unavailable).getAttempts());
    assertEquals("", event(unavailable).getPayload());
  }

  @Test
  void mfaSessionUsesThePersistedChallengeAndConsumesItsIdentifier() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    mfa.startChallenge(session, MfaMethod.EMAIL_CODE, f.user().getEmail(), f.user().getUserId());
    String id = (String) session.getAttribute(MfaService.ATTR_NOTIFICATION), otp = code(id);
    assertFalse(mfa.verify(session, otp, "foreign-user"));
    assertTrue(mfa.verify(session, " " + otp + " ", f.user().getUserId()));
    assertNull(session.getAttribute(MfaService.ATTR_NOTIFICATION));
    assertFalse(mfa.verify(session, otp, f.user().getUserId()));
    due(id);
    dispatcher.dispatch();
    assertEquals("SUPPRESSED", event(id).getStatus());
    verifyNoInteractions(mail);
  }

  @ParameterizedTest
  @ValueSource(strings = {"consumed", "expired", "cancelled"})
  void terminalChallengeBeforeHandoffSuppressesMailWithoutSmtp(String state) throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    terminate(f, id, otp, state);
    due(id);
    dispatcher.dispatch();
    assertEquals("SUPPRESSED", event(id).getStatus());
    assertEquals("", event(id).getPayload());
    assertFalse(notifications.verifyMfa(id, f.user().getUserId(), otp));
    verifyNoInteractions(mail);
  }

  void terminate(Fixture f, String id, String otp, String state) {
    if (state.equals("consumed"))
      assertTrue(notifications.verifyMfa(id, f.user().getUserId(), otp));
    if (state.equals("cancelled")) notifications.cancel(id);
    if (state.equals("expired")) {
      var n = records.findById(id).orElseThrow();
      n.setExpiresAt(Instant.EPOCH);
      records.save(n);
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"consumed", "expired", "cancelled"})
  void retryRechecksTheCurrentChallengeInsteadOfReplayingAStaleMail(String state) throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    when(mail.send(any())).thenReturn(EmailResult.failure("network lost"));
    due(id);
    dispatcher.dispatch();
    assertEquals("PENDING", event(id).getStatus());
    terminate(f, id, otp, state);
    due(id);
    dispatcher.dispatch();
    assertEquals("SUPPRESSED", event(id).getStatus());
    verify(mail).send(any());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "address",
        "disabled",
        "epoch",
        "deleted",
        "missing-notification",
        "unknown-purpose"
      })
  void identityChangesPreventDeliveryAndVerification(String change) throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    if (change.equals("missing-notification")) records.deleteById(id);
    else if (change.equals("unknown-purpose")) {
      var n = records.findById(id).orElseThrow();
      n.setPurpose("OTHER");
      records.save(n);
    } else if (change.equals("deleted")) {
      codes.deleteById(es.construk.authserver.util.TokenDigests.digest(f.code()));
      users.deleteById(f.user().getUserId());
    } else {
      var user = users.findById(f.user().getUserId()).orElseThrow();
      if (change.equals("address")) user.setEmail("changed@example.test");
      if (change.equals("disabled")) user.setEnabled(false);
      if (change.equals("epoch")) user.setSecurityEpoch(user.getSecurityEpoch() + 1);
      users.save(user);
    }
    due(id);
    dispatcher.dispatch();
    assertEquals("SUPPRESSED", event(id).getStatus());
    assertFalse(notifications.verifyMfa(id, f.user().getUserId(), otp));
    verifyNoInteractions(mail);
  }

  @Test
  void fiveBadAttemptsArePersistentAndCannotBeResetByAnotherSession() throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    assertFalse(notifications.verifyMfa(id, "foreign-user", otp));
    assertEquals(0, records.findById(id).orElseThrow().getAttempts());
    for (int i = 0; i < 5; i++)
      assertFalse(notifications.verifyMfa(id, f.user().getUserId(), "wrong"));
    assertEquals(5, records.findById(id).orElseThrow().getAttempts());
    assertFalse(notifications.verifyMfa(id, f.user().getUserId(), otp));
    due(id);
    dispatcher.dispatch();
    assertEquals("SUPPRESSED", event(id).getStatus());
    assertFalse(notifications.verifyMfa(null, f.user().getUserId(), otp));
    assertFalse(notifications.verifyMfa(id, null, otp));
    assertFalse(notifications.verifyMfa(id, f.user().getUserId(), null));
    assertFalse(notifications.verifyMfa(id, f.user().getUserId(), "x".repeat(129)));
  }

  @Test
  void concurrentVerificationHasOneWinner() throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    var pool = Executors.newFixedThreadPool(6);
    var start = new CountDownLatch(1);
    try {
      List<Future<Boolean>> results = new ArrayList<>();
      for (int i = 0; i < 6; i++)
        results.add(
            pool.submit(
                () -> {
                  start.await();
                  return notifications.verifyMfa(id, f.user().getUserId(), otp);
                }));
      start.countDown();
      int wins = 0;
      for (var result : results) if (result.get(120, TimeUnit.SECONDS)) wins++;
      assertEquals(1, wins);
    } finally {
      start.countDown();
      pool.shutdownNow();
      assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
    }
  }

  @Test
  void resendingCancelsThePreviousChallengeAndExplicitClearCancelsTheNewOne() throws Exception {
    var f = fixture(false);
    var session = new MockHttpSession();
    mfa.startChallenge(session, MfaMethod.EMAIL_CODE, f.user().getEmail(), f.user().getUserId());
    String old = (String) session.getAttribute(MfaService.ATTR_NOTIFICATION), otp = code(old);
    session.setAttribute("mfa.last_sent", Instant.EPOCH);
    mfa.startChallenge(session, MfaMethod.EMAIL_CODE, f.user().getEmail(), f.user().getUserId());
    String fresh = (String) session.getAttribute(MfaService.ATTR_NOTIFICATION);
    assertNotEquals(old, fresh);
    assertFalse(notifications.verifyMfa(old, f.user().getUserId(), otp));
    mfa.clear(session);
    due(old);
    due(fresh);
    dispatcher.dispatch();
    assertEquals("SUPPRESSED", event(old).getStatus());
    assertEquals("SUPPRESSED", event(fresh).getStatus());
    verifyNoInteractions(mail);
  }

  @Test
  void smtpWaitDoesNotKeepUserOrOutboxSqlLocks() throws Exception {
    var f = fixture(false);
    String id = queued(f), otp = code(id);
    due(id);
    var entered = new CountDownLatch(1);
    var release = new CountDownLatch(1);
    when(mail.send(any()))
        .thenAnswer(
            i -> {
              assertFalse(TransactionSynchronizationManager.isActualTransactionActive());
              entered.countDown();
              assertTrue(release.await(10, TimeUnit.SECONDS));
              return EmailResult.success("accepted", "ok");
            });
    var pool = Executors.newFixedThreadPool(2);
    try {
      var sending = pool.submit(dispatcher::dispatch);
      assertTrue(entered.await(10, TimeUnit.SECONDS));
      assertTrue(
          pool.submit(() -> notifications.verifyMfa(id, f.user().getUserId(), otp))
              .get(120, TimeUnit.SECONDS));
      release.countDown();
      sending.get(120, TimeUnit.SECONDS);
      assertEquals("DELIVERED", event(id).getStatus());
    } finally {
      release.countDown();
      pool.shutdownNow();
      assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"swap", "ciphertext", "cleartext", "format"})
  void invalidOrSwappedEnvelopesAreTerminalAndErased(String corruption) throws Exception {
    var f = fixture(false);
    String id = queued(f);
    var e = event(id);
    if (corruption.equals("swap")) e.setPayload(event(queued(f)).getPayload());
    if (corruption.equals("ciphertext")) {
      byte[] bytes =
          Base64.getDecoder()
              .decode(e.getPayload().substring(e.getPayload().indexOf("enc:v2:v1:") + 10));
      bytes[15] ^= 1;
      e.setPayload(id + ":enc:v2:v1:" + Base64.getEncoder().encodeToString(bytes));
    }
    if (corruption.equals("cleartext")) e.setPayload(id + ":not-encrypted");
    if (corruption.equals("format")) e.setPayload("not-an-envelope");
    events.save(e);
    due(id);
    if (corruption.equals(
        "swap")) { // The second valid event must not obscure the failed first delivery.
      var second =
          events.findAll().stream()
              .filter(x -> !x.getId().equals(e.getId()))
              .findFirst()
              .orElseThrow();
      second.setAvailableAt(Instant.now().plusSeconds(60));
      events.save(second);
    }
    dispatcher.dispatch();
    assertEquals("DEAD", event(id).getStatus());
    assertEquals("MAIL_ENVELOPE_INVALID", event(id).getLastError());
    assertEquals("", event(id).getPayload());
    verifyNoInteractions(mail);
  }

  @Test
  void invalidRecipientsAndSubjectsCannotCreateChallenges() throws Exception {
    var f = fixture(false);
    for (String address :
        Arrays.asList(
            null,
            "",
            "invalid",
            "a@b.test,b@b.test",
            "a@b.test\r\nBcc: victim@b.test",
            "Name <a@b.test>",
            "Group:a@b.test;",
            "x".repeat(255))) {
      f.user().setEmail(address);
      users.save(f.user());
      assertThrows(
          org.springframework.web.server.ResponseStatusException.class,
          () ->
              notifications.createMfa(
                  f.user().getUserId(), address, Instant.now().plusSeconds(60)));
    }
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> notifications.createMfa("missing", "a@b.test", Instant.now().plusSeconds(60)));
    var real = users.findById(f.user().getUserId()).orElseThrow();
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () -> notifications.createMfa(real.getUserId(), real.getEmail(), Instant.EPOCH));
    assertThrows(
        org.springframework.web.server.ResponseStatusException.class,
        () ->
            notifications.createMfa(
                real.getUserId(), real.getEmail(), Instant.now().plusSeconds(3600)));
    assertEquals(0, events.count());
  }

  @Test
  void lockAlertsAreAtomicDeduplicatedAndUseCurrentContactPolicy() throws Exception {
    var f = fixture(false);
    var policy = new SecurityPolicyEntity();
    policy.setApp(f.client().getApp());
    policy.setMaxMfaAttempts(1);
    policy.setContactEmail("security@example.test");
    policies.save(policy);
    security.onMfaFailure(f.user().getUserId(), f.client().getClientId(), null, null);
    assertEquals(1, events.count());
    verifyNoInteractions(mail);
    security.onMfaFailure(f.user().getUserId(), f.client().getClientId(), null, null);
    assertEquals(1, events.count());
    String id = records.findAll().getFirst().getId();
    long before = events.count();
    tx().executeWithoutResult(
            status ->
                notifications.locked(
                    f.client().getClientId(), f.user().getUserId(), "MFA", Instant.EPOCH));
    tx().executeWithoutResult(
            status ->
                notifications.locked(
                    f.client().getClientId(), f.user().getUserId(), "MFA", Instant.EPOCH));
    assertEquals(before + 1, events.count());
    policy.setContactEmail("replacement@example.test");
    policies.save(policy);
    for (var n : records.findAll()) due(n.getId());
    dispatcher.dispatch();
    assertEquals("SUPPRESSED", event(id).getStatus());
    verifyNoInteractions(mail);
  }
}
