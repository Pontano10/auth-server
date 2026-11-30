package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.config.PasswordRecoveryProperties;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.*;
import es.construk.authserver.service.*;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.sendmail.EmailResult;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

class PasswordRecoveryTest extends BrowserSessionTestSupport {
  static final String NEW_PASSWORD = "RecoveredStrong123!";
  @Autowired PasswordRecoveryRequests requests;
  @Autowired PasswordRecoveryService recovery;
  @Autowired PasswordRecoveryProperties settings;
  @Autowired IdentityNotificationRepository records;
  @Autowired OutboxEventRepository events;
  @Autowired OutboxStore store;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired SecretEnvelope envelope;
  @Autowired IdentityMailService notifications;
  @Autowired PasswordHistoryService history;
  @Autowired UserAppStateRepository states;
  @Autowired AuthorizationRevocationService revocations;
  @Autowired GlobalSecurityPolicyRepository policies;
  @Autowired tools.jackson.databind.ObjectMapper json;
  @Autowired es.construk.authserver.config.OidcProperties oidc;

  @BeforeEach
  void isolateRecovery() {
    events.deleteAll();
    records.deleteAll();
    reset(mail);
    settings.setEnabled(true);
    settings.setTokenLifetimeSeconds(900);
    settings.setResendSeconds(60);
    settings.setRequestsPerHour(5);
    when(mail.send(any())).thenReturn(EmailResult.success("fixture", "accepted"));
  }

  Fixture verified() throws Exception {
    var f = fixture(false);
    var user = users.findById(f.user().getUserId()).orElseThrow();
    user.setVerifiedEmailVersion(user.getEmailVersion());
    user.setEmailVerifiedAt(Instant.now());
    users.save(user);
    return f;
  }

  MockHttpServletRequestBuilder request(String username) {
    return post("/password/recovery/request")
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .with(csrf())
        .param("username", username);
  }

  OutboxEvent queued(String username) throws Exception {
    Set<String> before = new HashSet<>(events.findAll().stream().map(OutboxEvent::getId).toList());
    mvc.perform(request(username))
        .andExpect(status().isFound())
        .andExpect(redirectedUrl("/recover.html?requested"));
    return events.findAll().stream()
        .filter(e -> !before.contains(e.getId()))
        .findFirst()
        .orElseThrow();
  }

  String id(OutboxEvent e) {
    return e.getEventKey().substring(PasswordRecoveryRequests.TYPE.length() + 1);
  }

  OutboxStore.Delivery delivery(OutboxEvent e) {
    return new OutboxStore.Delivery(
        e.getId(), e.getEventType(), e.getPayload(), "lease", 1, e.getEventKey());
  }

  String prepared(Fixture f) throws Exception {
    var e = queued(f.user().getUsername());
    jdbc.update(
        "update identity_outbox set available_at='2000-01-01 00:00:00' where id=?", e.getId());
    var d = store.claim(e.getId());
    assertNotNull(
        d,
        () -> "Unclaimable fixture event: " + events.findById(e.getId()).orElseThrow().getStatus());
    store.complete(d, requests.deliver(d));
    var completed = events.findById(e.getId()).orElseThrow();
    assertEquals(
        "DELIVERED",
        completed.getStatus(),
        () -> "Unexpected recovery outbox result: " + completed.getLastError());
    return id(e);
  }

  String credential(String id) {
    String value =
        events.findByEventKey(IdentityMailService.TYPE + ":" + id).orElseThrow().getPayload();
    String clear =
        envelope.open(
            value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
    var matcher =
        java.util.regex.Pattern.compile("<code[^>]*>([a-f0-9-]{36}\\.[A-Za-z0-9_-]{43})</code>")
            .matcher(clear);
    assertTrue(matcher.find());
    return matcher.group(1);
  }

  MockHttpServletRequestBuilder confirm(String credential, String password) {
    return post("/password/recovery/confirm")
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .with(csrf())
        .param("credential", credential)
        .param("newPwd", password)
        .param("confirmPwd", password);
  }

  static LocalDateTime sqlTime(Instant value) {
    return LocalDateTime.ofInstant(value, ZoneOffset.UTC);
  }

  void cooldown(Fixture f) {
    jdbc.update(
        "update oidc_user set password_recovery_requested_at=? where user_id=?",
        sqlTime(Instant.now().minusSeconds(61)),
        f.user().getUserId());
  }

  @Test
  void anonymousRequestsAreUniformAndResolveAccountsOnlyAfterQueuing() throws Exception {
    var known = verified();
    var unverified = fixture(false);
    var disabled = verified();
    var u = users.findById(disabled.user().getUserId()).orElseThrow();
    u.setEnabled(false);
    users.save(u);
    var entries = new ArrayList<OutboxEvent>();
    for (String username :
        List.of(
            "unknown-" + UUID.randomUUID(),
            known.user().getUsername(),
            unverified.user().getUsername(),
            disabled.user().getUsername())) entries.add(queued(username));
    assertEquals(0, records.count());
    verifyNoInteractions(mail);
    assertEquals(
        0,
        users.findById(known.user().getUserId()).orElseThrow().getPasswordRecoveryRequestCount());
    dispatcher.dispatch();
    assertEquals(1, records.count());
    for (var entry : entries)
      assertEquals("", events.findById(entry.getId()).orElseThrow().getPayload());
    assertEquals(
        3,
        entries.stream()
            .filter(e -> events.findById(e.getId()).orElseThrow().getStatus().equals("SUPPRESSED"))
            .count());
    assertEquals(
        1,
        users.findById(known.user().getUserId()).orElseThrow().getPasswordRecoveryRequestCount());
  }

  /**
   * ASVS 6.3.8: the public request takes the same time for an existing and an unknown account.
   * Medians of alternating requests; a synchronous lookup, hash or mail on one side alone would
   * add tens of milliseconds, well above the margin.
   */
  @Test
  void anExistingAndAnUnknownAccountTakeTheSameTimeToRequest() throws Exception {
    String known = verified().user().getUsername();
    String unknown = "unknown-" + UUID.randomUUID();
    var timesKnown = new ArrayList<Long>();
    var timesUnknown = new ArrayList<Long>();
    for (int i = 0; i < 24; i++) {
      boolean warmUp = i < 4;
      for (String username : i % 2 == 0 ? List.of(known, unknown) : List.of(unknown, known)) {
        isolateRequestLimits();
        long start = System.nanoTime();
        mvc.perform(request(username)).andExpect(redirectedUrl("/recover.html?requested"));
        long took = System.nanoTime() - start;
        if (!warmUp) (username.equals(known) ? timesKnown : timesUnknown).add(took);
      }
    }
    long a = median(timesKnown), b = median(timesUnknown);
    System.out.printf("ASVS 6.3.8 recovery request median: known %.2f ms, unknown %.2f ms%n", a / 1e6, b / 1e6);
    assertTrue(Math.abs(a - b) < Math.max(15_000_000L, Math.min(a, b)), "known " + a + " ns, unknown " + b + " ns");
    verifyNoInteractions(mail);
  }

  private static long median(List<Long> values) {
    var sorted = new ArrayList<>(values);
    java.util.Collections.sort(sorted);
    return sorted.get(sorted.size() / 2);
  }

  @Test
  void csrfContentTypeMethodsAndQueryCredentialsAreEnforced() throws Exception {
    mvc.perform(get("/recover.html")).andExpect(status().isOk());
    mvc.perform(get("/password/recovery/policy"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("minLength").exists());
    mvc.perform(
            post("/password/recovery/request")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("username", "unknown"))
        .andExpect(status().isForbidden());
    mvc.perform(get("/password/recovery/request")).andExpect(status().isMethodNotAllowed());
    mvc.perform(get("/password/recovery/confirm")).andExpect(status().isMethodNotAllowed());
    mvc.perform(
            post("/password/recovery/request")
                .with(csrf())
                .contentType("application/json")
                .content("{}"))
        .andExpect(status().isUnsupportedMediaType());
    mvc.perform(request("unknown").queryParam("username", "in-query"))
        .andExpect(redirectedUrl("/recover.html?error=input"));
    mvc.perform(request(" ")).andExpect(redirectedUrl("/recover.html?error=input"));
    mvc.perform(request("a".repeat(256))).andExpect(redirectedUrl("/recover.html?error=input"));
    assertEquals(0, events.count());
    var f = verified();
    String id = prepared(f), token = credential(id);
    mvc.perform(confirm(token, NEW_PASSWORD).queryParam("credential", token))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    assertNull(records.findById(id).orElseThrow().getConsumedAt());
  }

  tools.jackson.databind.JsonNode mailPayload(String id) {
    String value =
        events.findByEventKey(IdentityMailService.TYPE + ":" + id).orElseThrow().getPayload();
    return json.readTree(
        envelope.open(
            value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id));
  }

  @Test
  void recoveryMailHasSafeSubjectMatchingHtmlAndTextAndAFragmentLink() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    var mail = mailPayload(id);
    String html = mail.get("html").asString(), text = mail.get("text").asString();
    String link = oidc.getIssuer() + "/recover.html#credential=" + token;
    // The long credential grants account takeover, so it never travels in the subject line.
    assertEquals("Recuperación de contraseña de construk.es", mail.get("subject").asString());
    assertTrue(html.contains("Recuperar contraseña</a>"));
    assertTrue(html.contains("href=\"" + link + "\""));
    assertTrue(html.contains("<code style=\"font-size:15px;word-break:break-all\">" + token + "</code>"));
    assertTrue(text.contains("Tu código de recuperación es: " + token));
    assertTrue(text.contains("Recuperar contraseña: " + link));
    assertTrue(html.contains("Tu código de recuperación es:"));
    // Fragment, not query: browsers never send it to the server, a proxy or its logs.
    assertFalse(link.contains("?"));
    assertTrue(html.contains("solo puede usarse una vez") && text.contains("solo puede usarse una vez"));
    var expires = records.findById(id).orElseThrow().getExpiresAt();
    assertTrue(expires.isAfter(Instant.now()) && expires.isBefore(Instant.now().plusSeconds(900)));
  }

  @Test
  void openingTheRecoveryPageDoesNotConsumeTheCredentialAndItWorksOnlyOnce() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    // A link scanner or preview fetches the page (the fragment is never sent): nothing is spent.
    mvc.perform(get("/recover.html")).andExpect(status().isOk());
    mvc.perform(get("/recover.html").queryParam("requested", "")).andExpect(status().isOk());
    var untouched = records.findById(id).orElseThrow();
    assertNull(untouched.getConsumedAt());
    assertEquals(0, untouched.getAttempts());
    mvc.perform(confirm(token, NEW_PASSWORD)).andExpect(redirectedUrl("/recover.html?changed"));
    assertNotNull(records.findById(id).orElseThrow().getConsumedAt());
    mvc.perform(confirm(token, NEW_PASSWORD + "x"))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
  }

  @Test
  void theLinkedCredentialStopsWorkingWhenItExpires() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    jdbc.update(
        "update identity_notification set expires_at=? where id=?",
        sqlTime(Instant.now().minusSeconds(5)),
        id);
    mvc.perform(confirm(token, NEW_PASSWORD))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    assertNull(records.findById(id).orElseThrow().getConsumedAt());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void resetRevokesAllCredentialsIncludingOfflineAndPreservesIdentityMfaAndOtherUsers(
      AccessTokenFormat format) throws Exception {
    var f = verified();
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    var offlineBrowser = new MockHttpSession();
    var offline = redeem(f, webCode(f, offlineBrowser, false));
    revocations.logout(offlineBrowser);
    var other = fixture(false);
    var otherTokens = exchange(other);
    String id = prepared(f), token = credential(id), userId = f.user().getUserId();
    var user = users.findById(userId).orElseThrow();
    user.setRequireMfa(true);
    user.setMfaMethod("COORDINATE_CARD");
    users.save(user);
    var state = new UserAppState();
    state.setId(new UserAppKey(userId, f.client().getApp().getId()));
    state.setPwdAttempts(5);
    state.setLockPwdUntil(Instant.now().plusSeconds(600));
    state.setMfaAttempts(4);
    state.setLockMfaUntil(Instant.now().plusSeconds(600));
    states.save(state);
    mvc.perform(confirm(token, NEW_PASSWORD).session(browser))
        .andExpect(status().isFound())
        .andExpect(redirectedUrl("/recover.html?changed"));
    assertNull(
        browser.getAttribute(
            org.springframework.security.web.context.HttpSessionSecurityContextRepository
                .SPRING_SECURITY_CONTEXT_KEY));
    var after = users.findById(userId).orElseThrow();
    assertTrue(passwords.matches(NEW_PASSWORD, after.getPasswordHash()));
    assertTrue(after.isRequireMfa());
    assertEquals("COORDINATE_CARD", after.getMfaMethod());
    assertTrue(after.isEmailVerified());
    assertEquals(f.user().getEmail(), after.getEmail());
    assertFalse(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    assertFalse(tokenIntrospection.introspect((String) offline.get("access_token"), null).active());
    assertTrue(
        tokenIntrospection.introspect((String) otherTokens.get("access_token"), null).active());
    assertThrows(RuntimeException.class, () -> refresh(f, issued));
    assertThrows(RuntimeException.class, () -> refresh(f, offline));
    assertThrows(RuntimeException.class, () -> exchange(f));
    assertEquals(
        "PASSWORD_RECOVERY", families.findById(family(issued)).orElseThrow().getRevocationReason());
    var st = states.findById(state.getId()).orElseThrow();
    assertEquals(0, st.getPwdAttempts());
    assertNull(st.getLockPwdUntil());
    assertEquals(4, st.getMfaAttempts());
    assertNotNull(st.getLockMfaUntil());
    assertEquals(2, history.recent(userId, 5).size());
    assertNotNull(records.findById(id).orElseThrow().getConsumedAt());
    assertEquals(
        1,
        records.findAll().stream()
            .filter(n -> IdentityMailService.PASSWORD_CHANGED.equals(n.getPurpose()))
            .count());
    mvc.perform(confirm(token, "AnotherStrong123!"))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    assertTrue(
        passwords.matches(NEW_PASSWORD, users.findById(userId).orElseThrow().getPasswordHash()));
  }

  @Test
  void malformedUnknownAndWrongPurposeCredentialsCannotResetAnyAccount() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    for (String bad :
        List.of(
            "",
            "!",
            UUID.randomUUID() + "." + "a".repeat(43),
            token.toUpperCase(),
            "a".repeat(500)))
      mvc.perform(confirm(bad, NEW_PASSWORD))
          .andExpect(redirectedUrl("/recover.html?error=credential"));
    String mfa =
        notifications.createMfa(
            f.user().getUserId(), f.user().getEmail(), Instant.now().plusSeconds(179));
    mvc.perform(confirm(mfa + "." + "a".repeat(43), NEW_PASSWORD))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    assertFalse(notifications.verifyMfa(id, f.user().getUserId(), token.substring(37)));
    assertEquals(
        Boolean.FALSE,
        new org.springframework.transaction.support.TransactionTemplate(contextTransactions())
            .execute(
                s ->
                    notifications.verifyEmail(
                        users.findById(f.user().getUserId()).orElseThrow(),
                        id,
                        token.substring(37))));
    assertTrue(
        passwords.matches(
            "TestPassword123!",
            users.findById(f.user().getUserId()).orElseThrow().getPasswordHash()));
  }

  @Autowired org.springframework.transaction.PlatformTransactionManager transactionManager;

  org.springframework.transaction.PlatformTransactionManager contextTransactions() {
    return transactionManager;
  }

  @Test
  void wrongSecretCommitsFiveAttemptsAndCancelsTheCredential() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    String wrong = id + "." + (token.charAt(37) == 'a' ? "b" : "a") + token.substring(38);
    for (int i = 1; i <= 5; i++) {
      mvc.perform(confirm(wrong, NEW_PASSWORD))
          .andExpect(redirectedUrl("/recover.html?error=credential"));
      assertEquals(i, records.findById(id).orElseThrow().getAttempts());
    }
    mvc.perform(confirm(token, NEW_PASSWORD))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    assertNotNull(records.findById(id).orElseThrow().getCancelledAt());
    assertTrue(
        passwords.matches(
            "TestPassword123!",
            users.findById(f.user().getUserId()).orElseThrow().getPasswordHash()));
  }

  @Test
  void passwordPolicyHistoryAndConfirmationErrorsRollBackProofAndDoNotRevoke() throws Exception {
    var f = verified();
    var issued = exchange(f);
    String id = prepared(f), token = credential(id);
    history.record(f.user().getUserId(), passwords.encode("Historical123!"));
    for (String bad : List.of("short", "TestPassword123!", "Historical123!", "x".repeat(257))) {
      mvc.perform(confirm(token, bad)).andExpect(redirectedUrl("/recover.html?error=policy"));
      assertNull(records.findById(id).orElseThrow().getConsumedAt());
      assertEquals(0, records.findById(id).orElseThrow().getAttempts());
      assertTrue(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
    }
    mvc.perform(confirm(token, NEW_PASSWORD).param("confirmPwd", "different"))
        .andExpect(redirectedUrl("/recover.html?error=policy"));
    assertNull(records.findById(id).orElseThrow().getConsumedAt());
    mvc.perform(confirm(token, NEW_PASSWORD)).andExpect(redirectedUrl("/recover.html?changed"));
  }

  @Test
  void expiredChangedAddressEpochDisabledAndLostProofInvalidateRecovery() throws Exception {
    for (String kind : List.of("expired", "email", "epoch", "disabled", "unverified")) {
      var f = verified();
      String id = prepared(f), token = credential(id);
      var user = users.findById(f.user().getUserId()).orElseThrow();
      switch (kind) {
        case "expired" ->
            jdbc.update(
                "update identity_notification set expires_at=? where id=?",
                sqlTime(Instant.now().minusSeconds(1)),
                id);
        case "email" -> {
          String before = user.getEmail();
          user.setEmail("away-" + UUID.randomUUID() + "@example.test");
          user.setEmail(before);
          users.save(user);
        }
        case "epoch" -> {
          user.setSecurityEpoch(user.getSecurityEpoch() + 1);
          users.save(user);
        }
        case "disabled" -> {
          user.setEnabled(false);
          users.save(user);
        }
        case "unverified" -> {
          user.setEmailVerifiedAt(null);
          users.save(user);
        }
      }
      mvc.perform(confirm(token, NEW_PASSWORD))
          .andExpect(redirectedUrl("/recover.html?error=credential"));
      assertTrue(
          passwords.matches(
              "TestPassword123!",
              users.findById(user.getUserId()).orElseThrow().getPasswordHash()));
      var event = events.findByEventKey(IdentityMailService.TYPE + ":" + id).orElseThrow();
      assertEquals(
          OutboxStore.Result.suppressed("MAIL_NO_LONGER_VALID"),
          notifications.deliver(delivery(event)));
    }
  }

  @Test
  void resendQuotaAndWorkerReplayArePersistentAndDoNotProlongExpiry() throws Exception {
    var f = verified();
    var entry = queued(f.user().getUsername());
    var first = requests.deliver(delivery(entry));
    assertTrue(first.success());
    String id = id(entry), original = credential(id);
    var expiry = records.findById(id).orElseThrow().getExpiresAt();
    assertEquals(
        OutboxStore.Result.suppressed("RECOVERY_REQUEST_IGNORED"),
        requests.deliver(delivery(entry)));
    assertEquals(original, credential(id));
    assertEquals(expiry, records.findById(id).orElseThrow().getExpiresAt());
    var tooSoon = queued(f.user().getUsername());
    assertEquals(
        OutboxStore.Result.suppressed("RECOVERY_REQUEST_IGNORED"),
        requests.deliver(delivery(tooSoon)));
    for (int i = 0; i < 4; i++) {
      cooldown(f);
      prepared(f);
    }
    assertNotNull(records.findById(id).orElseThrow().getCancelledAt());
    mvc.perform(confirm(original, NEW_PASSWORD))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    cooldown(f);
    var capped = queued(f.user().getUsername());
    assertEquals(
        OutboxStore.Result.suppressed("RECOVERY_REQUEST_IGNORED"),
        requests.deliver(delivery(capped)));
    assertEquals(
        5, users.findById(f.user().getUserId()).orElseThrow().getPasswordRecoveryRequestCount());
    jdbc.update(
        "update oidc_user set password_recovery_window_started_at=? where user_id=?",
        sqlTime(Instant.now().minusSeconds(3601)),
        f.user().getUserId());
    prepared(f);
    assertEquals(
        1, users.findById(f.user().getUserId()).orElseThrow().getPasswordRecoveryRequestCount());
  }

  @Test
  void delayedRequestsExpireFromOriginalRequestTimeAndTamperingCannotMintProof() throws Exception {
    var f = verified();
    var now = Instant.now();
    var existing = users.findById(f.user().getUserId()).orElseThrow();
    existing.setPasswordChangedAt(now.minusSeconds(600));
    existing.setEmailVerifiedAt(now.minusSeconds(600));
    users.save(existing);
    String id = UUID.randomUUID().toString();
    assertTrue(
        recovery.prepare(id, f.user().getUsername(), now.minusSeconds(120), now.plusSeconds(780)));
    assertEquals(
        now.plusSeconds(780).getEpochSecond(),
        records.findById(id).orElseThrow().getExpiresAt().getEpochSecond());
    assertFalse(
        recovery.prepare(
            UUID.randomUUID().toString(),
            f.user().getUsername(),
            now.minusSeconds(901),
            now.minusSeconds(1)));
    assertFalse(
        recovery.prepare(
            UUID.randomUUID().toString(),
            f.user().getUsername(),
            now.plusSeconds(60),
            now.plusSeconds(960)));
    assertFalse(recovery.prepare(UUID.randomUUID().toString(), f.user().getUsername(), null, null));
    var e = queued(f.user().getUsername());
    var changed =
        new OutboxStore.Delivery(
            e.getId(), e.getEventType(), e.getPayload() + "!", "lease", 1, e.getEventKey());
    assertEquals(OutboxStore.Result.dead("RECOVERY_INTENT_INVALID"), requests.deliver(changed));
    assertEquals(
        OutboxStore.Result.dead("RECOVERY_INTENT_INVALID"),
        requests.deliver(
            new OutboxStore.Delivery(
                e.getId(),
                e.getEventType(),
                e.getPayload(),
                "lease",
                1,
                PasswordRecoveryRequests.TYPE + ":" + UUID.randomUUID())));
    assertEquals(
        OutboxStore.Result.dead("RECOVERY_INTENT_INVALID"),
        requests.deliver(
            new OutboxStore.Delivery(
                e.getId(), e.getEventType(), e.getPayload(), "lease", 1, null)));
  }

  @Test
  void disablingRecoveryIsUniformAndRejectsPendingCredentialsWhileDisabled() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    settings.setEnabled(false);
    long count = events.count();
    mvc.perform(request(f.user().getUsername()))
        .andExpect(redirectedUrl("/recover.html?requested"));
    mvc.perform(request("missing")).andExpect(redirectedUrl("/recover.html?requested"));
    assertEquals(count, events.count());
    mvc.perform(confirm(token, NEW_PASSWORD))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    assertFalse(
        recovery.prepare(
            UUID.randomUUID().toString(),
            f.user().getUsername(),
            Instant.now(),
            Instant.now().plusSeconds(900)));
  }

  @Test
  void onlyOneConcurrentResetChangesThePasswordAndOtherSecretsBecomeInvalid() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    try (var pool = Executors.newFixedThreadPool(2)) {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<String>>();
      for (int i = 0; i < 2; i++) {
        String next = "Concurrent" + i + "Strong123!";
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return recovery.confirm(token, next, next);
                }));
      }
      start.countDown();
      int successes = 0;
      for (var task : tasks) if (task.get(120, TimeUnit.SECONDS) != null) successes++;
      assertEquals(1, successes);
    }
    assertEquals(1, records.findById(id).orElseThrow().getAttempts());
  }

  @Test
  void simultaneousRequestsCannotExceedThePerAccountBudget() throws Exception {
    var f = verified();
    var a = queued(f.user().getUsername());
    var b = queued(f.user().getUsername());
    try (var pool = Executors.newFixedThreadPool(2)) {
      var start = new CountDownLatch(1);
      var x =
          pool.submit(
              () -> {
                start.await();
                return requests.deliver(delivery(a));
              });
      var y =
          pool.submit(
              () -> {
                start.await();
                return requests.deliver(delivery(b));
              });
      start.countDown();
      var results = List.of(x.get(120, TimeUnit.SECONDS), y.get(120, TimeUnit.SECONDS));
      assertEquals(1, results.stream().filter(r -> r.code() == null).count());
    }
    assertEquals(
        1, users.findById(f.user().getUserId()).orElseThrow().getPasswordRecoveryRequestCount());
  }

  @Test
  void anUnrelatedBrowserIdentityAndItsCredentialsRemainUntouched() throws Exception {
    var recovered = verified();
    var other = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(other, webCode(other, browser, false));
    var stored =
        browser.getAttribute(
            org.springframework.security.web.context.HttpSessionSecurityContextRepository
                .SPRING_SECURITY_CONTEXT_KEY);
    String id = prepared(recovered);
    mvc.perform(confirm(credential(id), NEW_PASSWORD).session(browser))
        .andExpect(redirectedUrl("/recover.html?changed"));
    assertSame(
        stored,
        browser.getAttribute(
            org.springframework.security.web.context.HttpSessionSecurityContextRepository
                .SPRING_SECURITY_CONTEXT_KEY));
    assertTrue(tokenIntrospection.introspect((String) issued.get("access_token"), null).active());
  }

  @Test
  void recoveryContinuesOnlyAnExistingAuthorizationTransactionWithoutArbitraryReturnUrls()
      throws Exception {
    var f = verified();
    var browser = new MockHttpSession();
    String location = beginLogin(f, browser);
    String tx = transactionId(location);
    mvc.perform(
            request(f.user().getUsername())
                .session(browser)
                .param("transaction_id", tx)
                .param("return_url", "https://evil.test"))
        .andExpect(redirectedUrl("/recover.html?requested&transaction_id=" + tx));
    mvc.perform(
            request("unknown")
                .session(browser)
                .param("transaction_id", UUID.randomUUID().toString())
                .param("return_url", "https://evil.test"))
        .andExpect(redirectedUrl("/recover.html?requested"));
  }

  @Test
  void queuedRequestsCannotSurviveAPasswordChangeOrBecomeValidAfterNewEmailProof()
      throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    var pending = queued(f.user().getUsername());
    mvc.perform(confirm(token, NEW_PASSWORD)).andExpect(redirectedUrl("/recover.html?changed"));
    cooldown(f);
    assertEquals(
        OutboxStore.Result.suppressed("RECOVERY_REQUEST_IGNORED"),
        requests.deliver(delivery(pending)));
    assertFalse(records.existsById(id(pending)));
    var notYetVerified = fixture(false);
    var oldRequest = queued(notYetVerified.user().getUsername());
    var user = users.findById(notYetVerified.user().getUserId()).orElseThrow();
    user.setVerifiedEmailVersion(user.getEmailVersion());
    // Keep the proof timestamp safely after the queued request despite database timestamp precision.
    user.setEmailVerifiedAt(Instant.now().plusSeconds(1));
    users.save(user);
    assertEquals(
        OutboxStore.Result.suppressed("RECOVERY_REQUEST_IGNORED"),
        requests.deliver(delivery(oldRequest)));
    assertFalse(records.existsById(id(oldRequest)));
  }

  @Test
  void globalHistoryMayBeDisabledButCurrentPasswordStillCannotBeReusedAndTiesAreOrdered()
      throws Exception {
    var previous = policies.findById((short) 1);
    var policy =
        previous.orElseGet(
            () -> {
              var p = new GlobalSecurityPolicyEntity();
              p.setId((short) 1);
              return p;
            });
    int saved = policy.getPwdHistorySize();
    policy.setPwdHistorySize(0);
    policies.save(policy);
    try {
      var f = verified();
      String id = prepared(f), token = credential(id);
      mvc.perform(confirm(token, "TestPassword123!"))
          .andExpect(redirectedUrl("/recover.html?error=policy"));
      mvc.perform(confirm(token, NEW_PASSWORD)).andExpect(redirectedUrl("/recover.html?changed"));
      jdbc.update(
          "update oidc_password_history set changed_at=? where user_id=?",
          sqlTime(Instant.now().minusSeconds(1)),
          f.user().getUserId());
      assertTrue(
          passwords.matches(
              NEW_PASSWORD, history.recent(f.user().getUserId(), 1).getFirst().getPasswordHash()));
    } finally {
      if (previous.isPresent()) {
        policy.setPwdHistorySize(saved);
        policies.save(policy);
      } else policies.deleteById((short) 1);
    }
  }

  @Test
  void encryptedMailRetriesPreserveSecretAndExpiryAndEraseThePayloadOnAcceptance()
      throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    var expires = records.findById(id).orElseThrow().getExpiresAt();
    when(mail.send(any()))
        .thenReturn(
            EmailResult.failure(421, "private SMTP details"),
            EmailResult.success("fixture", "accepted"));
    var event = events.findByEventKey(IdentityMailService.TYPE + ":" + id).orElseThrow();
    // Select this event explicitly; the test controls retries, not wall-clock tick precision.
    jdbc.update(
        "update identity_outbox set available_at='2000-01-01 00:00:00' where id=?", event.getId());
    dispatcher.dispatch();
    event = events.findById(event.getId()).orElseThrow();
    assertEquals(1, event.getAttempts());
    assertEquals("PENDING", event.getStatus());
    assertEquals(token, credential(id));
    assertEquals(expires, records.findById(id).orElseThrow().getExpiresAt());
    jdbc.update(
        "update identity_outbox set available_at='2000-01-01 00:00:00' where id=?", event.getId());
    dispatcher.dispatch();
    var delivered = events.findById(event.getId()).orElseThrow();
    assertEquals("DELIVERED", delivered.getStatus());
    assertEquals("", delivered.getPayload());
    assertTrue(
        passwords.matches(
            "TestPassword123!",
            users.findById(f.user().getUserId()).orElseThrow().getPasswordHash()));
  }

  @Test
  void globalDisableAlsoSuppressesQueuedMailAndPasswordChangeCancelsOtherProofs() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    var event = events.findByEventKey(IdentityMailService.TYPE + ":" + id).orElseThrow();
    settings.setEnabled(false);
    assertEquals(
        OutboxStore.Result.suppressed("MAIL_NO_LONGER_VALID"),
        notifications.deliver(delivery(event)));
    settings.setEnabled(true);
    String mfa =
        notifications.createMfa(
            f.user().getUserId(), f.user().getEmail(), Instant.now().plusSeconds(179));
    mvc.perform(confirm(token, NEW_PASSWORD)).andExpect(redirectedUrl("/recover.html?changed"));
    assertNotNull(records.findById(mfa).orElseThrow().getCancelledAt());
    var alert =
        records.findAll().stream()
            .filter(n -> IdentityMailService.PASSWORD_CHANGED.equals(n.getPurpose()))
            .findFirst()
            .orElseThrow();
    var user = users.findById(f.user().getUserId()).orElseThrow();
    user.setSecurityEpoch(user.getSecurityEpoch() + 1);
    users.save(user);
    var notice =
        events.findByEventKey(IdentityMailService.TYPE + ":" + alert.getId()).orElseThrow();
    assertEquals(OutboxStore.Result.delivered(), notifications.deliver(delivery(notice)));
  }

  @Test
  void queuedIntentExpiryCannotBeExtendedByAConfigurationChangeAndOrphanedProofFailsClosed()
      throws Exception {
    var f = verified();
    var pending = queued(f.user().getUsername());
    settings.setTokenLifetimeSeconds(1800);
    assertTrue(requests.deliver(delivery(pending)).success());
    var notification = records.findById(id(pending)).orElseThrow();
    assertTrue(notification.getExpiresAt().isBefore(Instant.now().plusSeconds(1000)));
    String token = credential(id(pending));
    notification.setUserId(UUID.randomUUID().toString());
    records.save(notification);
    mvc.perform(confirm(token, NEW_PASSWORD))
        .andExpect(redirectedUrl("/recover.html?error=credential"));
    assertFalse(
        recovery.prepare(
            UUID.randomUUID().toString(), f.user().getUsername(), Instant.now(), null));
    assertFalse(
        recovery.prepare(
            UUID.randomUUID().toString(),
            f.user().getUsername(),
            Instant.now().minusSeconds(1),
            Instant.now().plusSeconds(1801)));
  }

  @Test
  void attemptsReloadAfterAnEarlierReadCannotLoseConcurrentFailures() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    String wrong = id + "." + (token.charAt(37) == 'a' ? "b" : "a") + token.substring(38);
    var loaded = new CountDownLatch(1);
    var proceed = new CountDownLatch(1);
    try (var pool = Executors.newSingleThreadExecutor()) {
      var first =
          pool.submit(
              () -> {
                var tx =
                    new org.springframework.transaction.support.TransactionTemplate(
                        transactionManager);
                tx.setIsolationLevel(
                    org.springframework.transaction.TransactionDefinition.ISOLATION_READ_COMMITTED);
                return tx.execute(
                    status -> {
                      records.findById(id).orElseThrow();
                      loaded.countDown();
                      try {
                        if (!proceed.await(20, TimeUnit.SECONDS))
                          throw new AssertionError("barrier timeout");
                      } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException(ex);
                      }
                      return recovery.confirm(wrong, NEW_PASSWORD, NEW_PASSWORD);
                    });
              });
      try {
        assertTrue(loaded.await(10, TimeUnit.SECONDS));
        assertNull(recovery.confirm(wrong, NEW_PASSWORD, NEW_PASSWORD));
      } finally {
        proceed.countDown();
      }
      assertNull(first.get(120, TimeUnit.SECONDS));
      assertEquals(2, records.findById(id).orElseThrow().getAttempts());
    }
  }

  @Test
  void cancellationReloadAfterAnEarlierReadRejectsTheSupersededCredential() throws Exception {
    var f = verified();
    String id = prepared(f), token = credential(id);
    var loaded = new CountDownLatch(1);
    var proceed = new CountDownLatch(1);
    try (var pool = Executors.newSingleThreadExecutor()) {
      var first =
          pool.submit(
              () -> {
                var tx =
                    new org.springframework.transaction.support.TransactionTemplate(
                        transactionManager);
                tx.setIsolationLevel(
                    org.springframework.transaction.TransactionDefinition.ISOLATION_READ_COMMITTED);
                return tx.execute(
                    status -> {
                      records.findById(id).orElseThrow();
                      loaded.countDown();
                      try {
                        if (!proceed.await(20, TimeUnit.SECONDS))
                          throw new AssertionError("barrier timeout");
                      } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException(ex);
                      }
                      return recovery.confirm(token, NEW_PASSWORD, NEW_PASSWORD);
                    });
              });
      String replacement;
      try {
        assertTrue(loaded.await(10, TimeUnit.SECONDS));
        cooldown(f);
        replacement = prepared(f);
      } finally {
        proceed.countDown();
      }
      assertNull(first.get(120, TimeUnit.SECONDS));
      assertTrue(
          passwords.matches(
              "TestPassword123!",
              users.findById(f.user().getUserId()).orElseThrow().getPasswordHash()));
      assertNotNull(recovery.confirm(credential(replacement), NEW_PASSWORD, NEW_PASSWORD));
    }
  }

  @Autowired AdminUsersService adminUsers;

  @Test
  void temporaryPasswordChangesAndGlobalRevocationInvalidateOlderQueuedRequests() throws Exception {
    for (boolean temporary : List.of(true, false)) {
      var f = verified();
      var pending = queued(f.user().getUsername());
      if (temporary)
        adminUsers.updateUser(
            f.user().getUserId(),
            new es.construk.authserver.data.request.AdminUserUpdateRequest(
                null, null, null, null, "TemporaryStrong123!"));
      else revocations.revokeAllSessions(f.user().getUserId());
      var user = users.findById(f.user().getUserId()).orElseThrow();
      assertNotNull(user.getSecurityEpochChangedAt());
      assertEquals(
          OutboxStore.Result.suppressed("RECOVERY_REQUEST_IGNORED"),
          requests.deliver(delivery(pending)));
      assertFalse(records.existsById(id(pending)));
      assertNotNull(prepared(f));
    }
  }
}
