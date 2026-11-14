package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.config.FactorRecoveryProperties;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.*;
import es.construk.authserver.util.TokenDigests;
import java.net.URI;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.ObjectMapper;

class FactorRecoveryTest extends BrowserSessionTestSupport {
  @Autowired FactorRecoveryService recovery;
  @Autowired FactorRecoveryProperties settings;
  @Autowired FactorRecoveryCodeRepository backups;
  @Autowired FactorRecoveryApprovalRepository approvals;
  @Autowired CoordinateCardMetaRepository metas;
  @Autowired CoordinateCellRepository cells;
  @Autowired ObjectMapper json;
  @Autowired es.construk.authserver.service.mail.IdentityMailService messages;
  @Autowired OutboxEventRepository events;
  @Autowired es.construk.authserver.security.SecretEnvelope envelope;
  @Autowired AdminCoordinateCardService cards;
  @Autowired UserTotpRepository totpRows;
  @Autowired AdminUsersService editors;
  @Autowired AuthorizationRevocationService revoke;

  record Login(Fixture f, Map<String, Object> issued, MockHttpSession browser) {
    String id() {
      return f.user().getUserId();
    }

    String token() {
      return (String) issued.get("access_token");
    }

    String path() {
      return "/admin/user/" + id() + "/factor-recovery";
    }

    MockHttpServletRequestBuilder auth(MockHttpServletRequestBuilder r) {
      return r.header("Authorization", "Bearer " + token());
    }
  }

  @BeforeEach
  void configuration() {
    settings.setEnabled(true);
    settings.setCodeCount(5);
    settings.setCodeLifetimeDays(2);
  }

  void card(Fixture f) {
    var m = new CoordinateCardMeta();
    m.setUserId(f.user().getUserId());
    m.setActiveVersion(1);
    m.setRows(1);
    m.setCols(1);
    m.setRowLabels("A");
    m.setColStart(1);
    m.setValueLength(6);
    m.setAlphabet("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
    metas.save(m);
    var c = new CoordinateCell();
    c.setUserId(f.user().getUserId());
    c.setVersion(1);
    c.setCell("A1");
    c.setValueHash(passwords.encode("CARD42"));
    cells.save(c);
  }

  Login login(boolean mfa, AccessTokenFormat format) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    adminAudience(f);
    if (mfa) {
      var u = users.findById(f.user().getUserId()).orElseThrow();
      u.setRequireMfa(true);
      u.setMfaMethod("COORDINATE_CARD");
      users.save(u);
      card(f);
    }
    var browser = new MockHttpSession();
    String code = mfa ? code(f, browser, null) : webCode(f, browser, false);
    return new Login(f, redeem(f, code), browser);
  }

  Login login() throws Exception {
    return login(true, AccessTokenFormat.OPAQUE);
  }

  String code(Fixture f, MockHttpSession browser, String backup) throws Exception {
    String location =
        mvc.perform(authorize(f, browser, "login")).andReturn().getResponse().getRedirectedUrl();
    location =
        mvc.perform(loginFor(f, browser, location)).andReturn().getResponse().getRedirectedUrl();
    for (int i = 0; i < 7; i++) {
      if (location.startsWith("https://client.test/cb"))
        return org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("code");
      if (location.contains("/consent"))
        location =
            mvc.perform(
                    post("/auth-server/consent/decide")
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .param("transaction_id", transactionId(location))
                        .param("decision", "accept"))
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      else if (location.contains("/mfa")) {
        String flow = transactionId(location);
        mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
            .andExpect(status().isOk());
        location =
            mvc.perform(
                    post("/auth-server/mfa/" + (backup == null ? "verify" : "recovery/verify"))
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .contentType("application/x-www-form-urlencoded")
                        .param("transaction_id", flow)
                        .param("code", backup == null ? "CARD42" : backup))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      } else
        location =
            mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
    }
    throw new AssertionError(location);
  }

  FactorRecoveryService.Issued generate(Login a) throws Exception {
    return json.readValue(
        mvc.perform(a.auth(post(a.path() + "/codes")).contentType("application/json").content("{}"))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString(),
        FactorRecoveryService.Issued.class);
  }

  MockHttpServletRequestBuilder admin(Login actor, Login target, String operation, Object body) {
    return actor
        .auth(post("/admin/superadmin/users/" + target.id() + "/factor-recovery/" + operation))
        .contentType("application/json")
        .content(json.writeValueAsString(body));
  }

  FactorRecoveryService.Approval request(Login actor, Login target) throws Exception {
    return json.readValue(
        mvc.perform(admin(actor, target, "request", Map.of("evidenceReference", "TICKET-42")))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString(),
        FactorRecoveryService.Approval.class);
  }

  void age(Login a) {
    jdbc.update(
        "update oidc_user set factor_recovery_issued_at='2000-01-01' where user_id=?", a.id());
  }

  @ParameterizedTest
  @EnumSource(AccessTokenFormat.class)
  void batchIsPrivateBoundSingleUseAndRegenerationInvalidatesIt(AccessTokenFormat format)
      throws Exception {
    var a = login(true, format);
    var issued = generate(a);
    assertEquals(5, issued.codes().size());
    assertFalse(issued.toString().contains(issued.codes().getFirst()));
    String status =
        mvc.perform(a.auth(get(a.path())))
            .andExpect(jsonPath("remaining").value(5))
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertFalse(status.contains(issued.codes().getFirst()));
    var stored = backups.findById(issued.codes().getFirst().substring(0, 36)).orElseThrow();
    assertFalse(stored.getDigest().contains(issued.codes().getFirst().substring(37)));
    assertTrue(recovery.consume(a.id(), issued.codes().getFirst()));
    assertFalse(recovery.consume(a.id(), issued.codes().getFirst()));
    mvc.perform(a.auth(post(a.path() + "/codes")).contentType("application/json"))
        .andExpect(status().isTooManyRequests());
    age(a);
    var next = generate(a);
    assertFalse(recovery.consume(a.id(), issued.codes().get(1)));
    assertTrue(recovery.consume(a.id(), next.codes().getFirst()));
  }

  @Test
  void oneConcurrentConsumerWins() throws Exception {
    var a = login();
    String c = generate(a).codes().getFirst();
    try (var pool = Executors.newFixedThreadPool(2)) {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<Boolean>>();
      for (int i = 0; i < 2; i++)
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return recovery.consume(a.id(), c);
                }));
      start.countDown();
      int accepted = 0;
      for (var t : tasks) if (t.get(120, TimeUnit.SECONDS)) accepted++;
      assertEquals(1, accepted);
    }
  }

  @Test
  void passwordOnlyOrStaleAuthenticationCannotGenerateOrReplace() throws Exception {
    var a = login(false, AccessTokenFormat.OPAQUE);
    mvc.perform(a.auth(post(a.path() + "/codes")).contentType("application/json"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.error").value("reauthentication_required"));
    mvc.perform(a.auth(post(a.path() + "/coordinate-card")).contentType("application/json"))
        .andExpect(status().isForbidden());
    var b = login();
    jdbc.update(
        "update oidc_authorization_grant set authenticated_at='2000-01-01' where id=(select"
            + " grant_id from oidc_token_family where id=?)",
        family(b.issued()));
    mvc.perform(b.auth(post(b.path() + "/codes")).contentType("application/json"))
        .andExpect(status().isForbidden());
  }

  @Test
  void codesDoNotCrossUsersExpireAndEnforcePersistentBudget() throws Exception {
    var a = login();
    var b = login();
    var issued = generate(a);
    String c = issued.codes().getFirst();
    assertFalse(recovery.consume(b.id(), c));
    for (int i = 0; i < 5; i++) assertFalse(recovery.consume(a.id(), i == 0 ? null : "bad"));
    assertFalse(recovery.consume(a.id(), c));
    assertEquals(5, users.findById(a.id()).orElseThrow().getFactorRecoveryFailures());
    jdbc.update(
        "update oidc_user set factor_recovery_locked_until='2000-01-01' where user_id=?", a.id());
    assertTrue(recovery.consume(a.id(), c));
    String expired = issued.codes().get(1);
    jdbc.update(
        "update oidc_factor_recovery_code set expires_at='2000-01-01' where id=?",
        expired.substring(0, 36));
    assertFalse(recovery.consume(a.id(), expired));
    assertFalse(recovery.consume(a.id(), UUID.randomUUID() + "." + "x".repeat(22)));
    String wrong = issued.codes().get(2);
    assertFalse(recovery.consume(a.id(), wrong.substring(0, 37) + "!".repeat(22)));
    assertFalse(recovery.consume(a.id(), wrong.substring(0, 37) + "x".repeat(22)));
  }

  @Test
  void disabledConfigurationAndDisabledAccountFailClosed() throws Exception {
    var a = login();
    var c = generate(a).codes().getFirst();
    settings.setEnabled(false);
    assertFalse(recovery.consume(a.id(), c));
    mvc.perform(a.auth(post(a.path() + "/codes")).contentType("application/json"))
        .andExpect(status().isConflict());
    settings.setEnabled(true);
    var u = users.findById(a.id()).orElseThrow();
    u.setEnabled(false);
    users.save(u);
    assertFalse(recovery.consume(a.id(), c));
  }

  @Test
  void backupIsAnActualSecondFactorInBrowserFlow() throws Exception {
    var a = login();
    String backup = generate(a).codes().getFirst();
    var browser = new MockHttpSession();
    var issued = redeem(a.f(), code(a.f(), browser, backup));
    var t =
        tokens
            .findByAccessToken(TokenDigests.digest((String) issued.get("access_token")))
            .orElseThrow();
    String methods =
        jdbc.queryForObject(
            "select g.authentication_methods from oidc_authorization_grant g join oidc_token_family"
                + " f on f.grant_id=g.id where f.id=?",
            String.class,
            t.getFamilyId());
    assertTrue(methods.contains("mfa"));
    assertTrue(methods.contains("urn:construk:amr:recovery_code"));
    assertTrue(users.findById(a.id()).orElseThrow().isRequireMfa());
    assertFalse(recovery.consume(a.id(), backup));
  }

  @Test
  void publicFallbackRequiresCsrfPasswordFlowAndBodyTransport() throws Exception {
    mvc.perform(
            post("/mfa/recovery/verify")
                .contentType("application/x-www-form-urlencoded")
                .param("code", "bad"))
        .andExpect(status().isForbidden());
    mvc.perform(
            post("/mfa/recovery/verify")
                .with(csrf())
                .contentType("application/x-www-form-urlencoded")
                .param("code", "bad"))
        .andExpect(redirectedUrl("/login.html"));
    mvc.perform(
            post("/mfa/recovery/verify")
                .session(new MockHttpSession())
                .with(csrf())
                .contentType("application/x-www-form-urlencoded")
                .param("code", "bad"))
        .andExpect(redirectedUrl("/login.html"));
  }

  @Test
  void ownerReplacementRevokesEverythingAndKeepsMfaAndUnrelatedIdentity() throws Exception {
    var a = login();
    var b = login();
    var c = generate(a).codes().getFirst();
    mvc.perform(a.auth(post(a.path() + "/coordinate-card")).contentType("application/json"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("sessionsRevoked").value(true))
        .andExpect(jsonPath("version").value(2));
    assertFalse(tokenIntrospection.introspect(a.token(), null).active());
    assertTrue(tokenIntrospection.introspect(b.token(), null).active());
    assertThrows(RuntimeException.class, () -> refresh(a.f(), a.issued()));
    assertFalse(recovery.consume(a.id(), c));
    assertTrue(users.findById(a.id()).orElseThrow().isRequireMfa());
  }

  @Test
  void administrativeRecoveryNeedsTwoDistinctRecentMfaSuperadmins() throws Exception {
    var a = login();
    var b = login();
    var target = login();
    var backup = generate(target).codes().getFirst();
    var req = request(a, target);
    mvc.perform(admin(a, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
    mvc.perform(admin(target, target, "request", Map.of("evidenceReference", "TICKET-42")))
        .andExpect(status().isForbidden());
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isOk())
        .andExpect(jsonPath("card.version").value(2));
    assertFalse(recovery.consume(target.id(), backup));
    assertFalse(tokenIntrospection.introspect(target.token(), null).active());
    assertTrue(tokenIntrospection.introspect(a.token(), null).active());
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
  }

  @Test
  void adminRequestRequiresEvidenceAndExistingFactor() throws Exception {
    var a = login();
    var target = login(false, AccessTokenFormat.OPAQUE);
    mvc.perform(admin(a, target, "request", Map.of("evidenceReference", " ")))
        .andExpect(status().isBadRequest());
    mvc.perform(admin(a, target, "request", Map.of("evidenceReference", "bad reference")))
        .andExpect(status().isBadRequest());
    mvc.perform(admin(a, target, "request", Map.of("evidenceReference", "TICKET-42")))
        .andExpect(status().isConflict());
  }

  @Test
  void expiredReplacedOrRevokedRequestsCannotBeApproved() throws Exception {
    var a = login();
    var b = login();
    var target = login();
    mvc.perform(admin(b, target, "approve", Map.of("requestId", UUID.randomUUID().toString())))
        .andExpect(status().isForbidden());
    var req = request(a, target);
    request(a, target);
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
    req = request(a, target);
    jdbc.update(
        "update oidc_factor_recovery_approval set expires_at='2000-01-01' where user_id=?",
        target.id());
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
    req = request(a, target);
    revoke.revokeForUser(a.id());
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
  }

  @Test
  void changedTargetEpochOrRequesterPermissionInvalidatesApproval() throws Exception {
    var a = login();
    var b = login();
    var target = login();
    var req = request(a, target);
    revoke.revokeForUser(target.id());
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
    req = request(a, target);
    jdbc.update("delete from oidc_user_role where user_id=?", a.id());
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
  }

  @Test
  void passwordOnlyAdminCannotRequestAndOwnerCannotReadAnotherBatch() throws Exception {
    var a = login(false, AccessTokenFormat.OPAQUE);
    var target = login();
    mvc.perform(admin(a, target, "request", Map.of("evidenceReference", "TICKET-42")))
        .andExpect(status().isForbidden());
    mvc.perform(a.auth(get(target.path()))).andExpect(status().isForbidden());
  }

  @Test
  void legacyCardAndEditRoutesCannotReplaceOrRemoveFactors() throws Exception {
    var a = login();
    mvc.perform(
            a.auth(post("/admin/superadmin/users/" + a.id() + "/coordinate-card"))
                .contentType("application/json")
                .content("{\"revokeSessions\":false}"))
        .andExpect(status().isConflict());
    mvc.perform(
            a.auth(put("/admin/users/" + a.id()))
                .contentType("application/json")
                .content("{\"requireMfa\":false}"))
        .andExpect(status().isConflict());
    mvc.perform(
            a.auth(put("/admin/users/" + a.id()))
                .contentType("application/json")
                .content("{\"mfaMethod\":\"EMAIL_CODE\"}"))
        .andExpect(status().isConflict());
  }

  @Test
  void concurrentRegenerationCannotCreateTwoAcceptedBatches() throws Exception {
    var a = login();
    try (var pool = Executors.newFixedThreadPool(2)) {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<Integer>>();
      for (int i = 0; i < 2; i++)
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return mvc.perform(
                          a.auth(post(a.path() + "/codes")).contentType("application/json"))
                      .andReturn()
                      .getResponse()
                      .getStatus();
                }));
      start.countDown();
      var results = new ArrayList<Integer>();
      for (var t : tasks) results.add(t.get(120, TimeUnit.SECONDS));
      Collections.sort(results);
      assertEquals(List.of(200, 429), results);
      assertEquals(5, recovery.status(a.id()).remaining());
    }
  }

  @Test
  void concurrentApprovalsReplaceTheFactorOnlyOnce() throws Exception {
    var a = login();
    var b = login();
    var target = login();
    var req = request(a, target);
    try (var pool = Executors.newFixedThreadPool(2)) {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<Integer>>();
      for (int i = 0; i < 2; i++)
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return mvc.perform(
                          admin(b, target, "approve", Map.of("requestId", req.requestId())))
                      .andReturn()
                      .getResponse()
                      .getStatus();
                }));
      start.countDown();
      var results = new ArrayList<Integer>();
      for (var t : tasks) results.add(t.get(120, TimeUnit.SECONDS));
      assertEquals(1, results.stream().filter(status -> status == 200).count());
      assertTrue(
          results.stream().allMatch(status -> status == 200 || status == 403 || status == 503));
      assertEquals(2, metas.findById(target.id()).orElseThrow().getActiveVersion());
    }
  }

  @Test
  void selfRegenerationCancelsPendingAdministrativeRecovery() throws Exception {
    var a = login();
    var b = login();
    var target = login();
    var req = request(a, target);
    generate(target);
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
  }

  @Test
  void anInactiveRequesterCannotAuthorizeRecovery() throws Exception {
    var a = login();
    var b = login();
    var target = login();
    var req = request(a, target);
    var u = users.findById(a.id()).orElseThrow();
    u.setEnabled(false);
    users.save(u);
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
  }

  String otp(String id) {
    var payload = events.findByEventKey("IDENTITY_MAIL:" + id).orElseThrow().getPayload();
    String clear =
        envelope.open(
            payload.substring(payload.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
    var matcher = java.util.regex.Pattern.compile("(\\d{6})</strong>").matcher(clear);
    assertTrue(matcher.find());
    return matcher.group(1);
  }

  Login emailTarget() throws Exception {
    var target = login();
    var u = users.findById(target.id()).orElseThrow();
    u.setMfaMethod("EMAIL_CODE");
    u.setVerifiedEmailVersion(u.getEmailVersion());
    u.setEmailVerifiedAt(Instant.now());
    users.save(u);
    return target;
  }

  @Test
  void replacingAnEmailFactorNeedsDualApprovalAndInvalidatesItsProofAndBackups() throws Exception {
    var a = login();
    var b = login();
    var target = emailTarget();
    var old = generate(target).codes().getFirst();
    String email = "replaced-" + UUID.randomUUID() + "@example.test";
    var req =
        json.readValue(
            mvc.perform(
                    admin(
                        a,
                        target,
                        "request",
                        Map.of("evidenceReference", "TICKET-EMAIL", "replacementEmail", email)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString(),
            FactorRecoveryService.Approval.class);
    mvc.perform(b.auth(get("/admin/superadmin/users/" + target.id() + "/factor-recovery/request")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("replacementEmail").value(email));
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isOk())
        .andExpect(jsonPath("emailChanged").value(true))
        .andExpect(jsonPath("card").isEmpty());
    var u = users.findById(target.id()).orElseThrow();
    assertEquals(email, u.getEmail());
    assertFalse(u.isEmailVerified());
    assertTrue(u.isRequireMfa());
    assertEquals("EMAIL_CODE", u.getMfaMethod());
    assertFalse(tokenIntrospection.introspect(target.token(), null).active());
    assertFalse(recovery.consume(target.id(), old));
    assertTrue(
        jdbc.queryForObject(
                "select count(*) from identity_notification where user_id=? and"
                    + " purpose='FACTOR_EMAIL_CHANGED'",
                Long.class,
                target.id())
            > 0);
  }

  @Test
  void aSingleAdministratorCannotReplaceAnotherUsersEmailFactorThroughEditing() throws Exception {
    var a = login();
    var target = emailTarget();
    var mixedCase = users.findById(target.id()).orElseThrow();
    mixedCase.setMfaMethod("email_code");
    users.save(mixedCase);
    String email = "not-authorized-" + UUID.randomUUID() + "@example.test";
    mvc.perform(
            a.auth(put("/admin/users/" + target.id()))
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("email", email))))
        .andExpect(status().isForbidden());
    mvc.perform(a.auth(post("/admin/superadmin/users/" + target.id() + "/coordinate-card")))
        .andExpect(status().isConflict());
    assertNotEquals(email, users.findById(target.id()).orElseThrow().getEmail());
  }

  @Test
  void emailRecoveryRejectsMissingInvalidSameAndConflictingDestinations() throws Exception {
    var a = login();
    var b = login();
    var target = emailTarget();
    mvc.perform(admin(a, target, "request", Map.of("evidenceReference", "TICKET-EMAIL")))
        .andExpect(status().isBadRequest());
    for (String email : List.of("invalid", target.f().user().getEmail()))
      mvc.perform(
              admin(
                  a,
                  target,
                  "request",
                  Map.of("evidenceReference", "TICKET-EMAIL", "replacementEmail", email)))
          .andExpect(status().isBadRequest());
    var req =
        json.readValue(
            mvc.perform(
                    admin(
                        a,
                        target,
                        "request",
                        Map.of(
                            "evidenceReference",
                            "TICKET-EMAIL",
                            "replacementEmail",
                            b.f().user().getEmail())))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString(),
            FactorRecoveryService.Approval.class);
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isConflict());
    var card = login();
    mvc.perform(
            admin(
                a,
                card,
                "request",
                Map.of("evidenceReference", "TICKET-CARD", "replacementEmail", "new@example.test")))
        .andExpect(status().isConflict());
  }

  @Test
  void aRecoveredOwnerMayChangeTheirEmailFactorWithRecentMfa() throws Exception {
    var target = emailTarget();
    var email = "own-factor-" + UUID.randomUUID() + "@example.test";
    mvc.perform(
            target
                .auth(put("/admin/user/" + target.id() + "/email"))
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("email", email))))
        .andExpect(status().isOk());
    assertEquals(email, users.findById(target.id()).orElseThrow().getEmail());
  }

  @Test
  void anEmailFactorRequiredOnlyByAClientStillProtectsTheAddress() throws Exception {
    var actor = login();
    var target = login(false, AccessTokenFormat.OPAQUE);
    target.f().client().setRequireMfa(true);
    target.f().client().setMfaMethod("EMAIL_CODE");
    clients.save(target.f().client());
    String id =
        messages.createMfa(
            target.id(), target.f().user().getEmail(), Instant.now().plusSeconds(170));
    assertTrue(messages.verifyMfa(id, target.id(), otp(id)));
    assertTrue(users.findById(target.id()).orElseThrow().isEmailFactorEnrolled());
    String next = "client-factor-" + UUID.randomUUID() + "@example.test";
    for (var caller : List.of(actor, target))
      mvc.perform(
              caller
                  .auth(put("/admin/users/" + target.id()))
                  .contentType("application/json")
                  .content(json.writeValueAsString(Map.of("email", next))))
          .andExpect(status().isForbidden());
    mvc.perform(
            admin(
                actor,
                target,
                "request",
                Map.of("evidenceReference", "TICKET-CLIENT-EMAIL", "replacementEmail", next)))
        .andExpect(status().isOk());
  }

  @Test
  void administrativeMfaValuesAreValidatedBeforePersistingAnUnsupportedFactor() throws Exception {
    var actor = login();
    for (String method : List.of("UNKNOWN", "email_code", " "))
      mvc.perform(
              actor
                  .auth(post("/admin/users"))
                  .contentType("application/json")
                  .content(
                      json.writeValueAsString(
                          Map.of(
                              "username",
                              "invalid-" + UUID.randomUUID(),
                              "requireMfa",
                              true,
                              "mfaMethod",
                              method))))
          .andExpect(status().isBadRequest());
  }

  @Autowired es.construk.authserver.jpa.repository.AuthorizationGrantRepository grants;
  @Autowired es.construk.authserver.jpa.repository.AuditLogRepository auditLogs;

  org.springframework.test.web.servlet.ResultActions privileged(Login a) throws Exception {
    return mvc.perform(
        a.auth(
            delete(
                "/admin/superadmin/apps/"
                    + a.f().client().getApp().getCode()
                    + "/security-policy")));
  }

  @Test
  void privilegedOperationsAcceptFreshEvidenceAtTheActorsAssuranceLevel() throws Exception {
    var mfa = login();
    var pwd = login(false, AccessTokenFormat.JWT);
    for (var a : List.of(mfa, pwd)) {
      int status = privileged(a).andReturn().getResponse().getStatus();
      assertEquals(200, status);
    }
    var details =
        auditLogs.findAll().stream()
            .filter(l -> "STEP_UP".equals(l.getAction()))
            .filter(l -> List.of(mfa.id(), pwd.id()).contains(l.getActor()))
            .map(es.construk.authserver.jpa.entity.AuditLog::getDetails)
            .toList();
    assertTrue(details.contains("level=mfa;policy=step-up-v1"));
    assertTrue(details.contains("level=pwd;policy=step-up-v1"));
  }

  @Test
  void staleAuthenticationDoesNotSatisfyStepUp() throws Exception {
    var a = login();
    for (var g : grants.findAll())
      if (g.getUser() != null && a.id().equals(g.getUser().getUserId())) {
        g.setAuthenticatedAt(java.time.Instant.now().minusSeconds(301));
        grants.save(g);
      }
    privileged(a).andExpect(status().isForbidden());
  }

  @Test
  void enrollingAFactorRaisesTheRequiredAssuranceForExistingTokens() throws Exception {
    var a = login(false, AccessTokenFormat.OPAQUE);
    var u = users.findById(a.id()).orElseThrow();
    u.setMfaMethod("COORDINATE_CARD");
    users.save(u);
    privileged(a).andExpect(status().isForbidden());
  }

  @Test
  void keyRotationRequiresStepUp() throws Exception {
    var a = login();
    for (var g : grants.findAll())
      if (g.getUser() != null && a.id().equals(g.getUser().getUserId())) {
        g.setAuthenticatedAt(java.time.Instant.now().minusSeconds(600));
        grants.save(g);
      }
    mvc.perform(a.auth(post("/admin/superadmin/keys/encrypt-existing")))
        .andExpect(status().isForbidden());
  }

  Login totpTarget(String email) throws Exception {
    var target = login();
    var u = users.findById(target.id()).orElseThrow();
    u.setMfaMethod("TOTP");
    u.setEmail(email);
    u.setVerifiedEmailVersion(u.getEmailVersion());
    u.setEmailVerifiedAt(Instant.now());
    users.save(u);
    var row = new UserTotp();
    row.setUserId(target.id());
    row.setSecret("sealed");
    row.setCreatedAt(Instant.now());
    row.setConfirmedAt(Instant.now());
    totpRows.save(row);
    return target;
  }

  @Test
  void lostAuthenticatorIsResetToEmailCodesWithDualApprovalAndRevokesBackups() throws Exception {
    var a = login();
    var b = login();
    var target = totpTarget("totp-" + UUID.randomUUID() + "@example.test");
    generate(target);
    var req = request(a, target);
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isOk());
    var after = users.findById(target.id()).orElseThrow();
    assertEquals("EMAIL_CODE", after.getMfaMethod());
    assertTrue(after.isRequireMfa());
    assertTrue(totpRows.findById(target.id()).isEmpty());
    assertEquals(0, backups.countByUserIdAndConsumedAtIsNullAndExpiresAtAfter(target.id(), Instant.now()));
    mvc.perform(admin(b, target, "approve", Map.of("requestId", req.requestId())))
        .andExpect(status().isForbidden());
  }

  @Test
  void authenticatorResetNeedsAMailboxAndRefusesAReplacementAddress() throws Exception {
    var a = login();
    var noMail = totpTarget("totp-" + UUID.randomUUID() + "@example.test");
    var u = users.findById(noMail.id()).orElseThrow();
    u.setEmail(null);
    users.save(u);
    mvc.perform(admin(a, noMail, "request", Map.of("evidenceReference", "TICKET-TOTP")))
        .andExpect(status().isConflict());
    var withMail = totpTarget("totp-" + UUID.randomUUID() + "@example.test");
    mvc.perform(
            admin(
                a,
                withMail,
                "request",
                Map.of("evidenceReference", "TICKET-TOTP", "replacementEmail", "x@example.test")))
        .andExpect(status().isConflict());
  }
}
