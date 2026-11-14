package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.service.*;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.sendmail.EmailResult;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.ObjectMapper;

class EmailVerificationTest extends BrowserSessionTestSupport {
  @Autowired EmailIdentityService emails;
  @Autowired IdentityMailService messages;
  @Autowired IdentityNotificationRepository records;
  @Autowired OutboxEventRepository events;
  @Autowired SecretEnvelope envelope;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired ObjectMapper json;

  record Login(Fixture f, Map<String, Object> issued) {
    String id() {
      return f.user().getUserId();
    }

    String token() {
      return (String) issued.get("access_token");
    }

    String path() {
      return "/admin/user/" + id();
    }

    MockHttpServletRequestBuilder auth(MockHttpServletRequestBuilder request) {
      return request.header("Authorization", "Bearer " + token());
    }
  }

  Login login(AccessTokenFormat format) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    App global =
        apps.findByCode("GLOBAL")
            .orElseGet(
                () -> {
                  var a = new App();
                  a.setCode("GLOBAL");
                  a.setName("Global");
                  return apps.save(a);
                });
    Role role =
        roles
            .findByAppCodeAndName("GLOBAL", "superadmin")
            .orElseGet(
                () -> {
                  var r = new Role();
                  r.setApp(global);
                  r.setName("superadmin");
                  return roles.save(r);
                });
    var ur = new UserRole();
    ur.setId(new UserRoleId(f.user().getUserId(), role.getId()));
    ur.setUser(f.user());
    ur.setRole(role);
    userRoles.save(ur);
    Audience aud =
        audiences
            .findByAud("GLOBAL_ADMIN")
            .orElseGet(
                () -> {
                  var a = new Audience();
                  a.setApp(global);
                  a.setAud("GLOBAL_ADMIN");
                  return audiences.save(a);
                });
    var ca = new ClientAudience();
    ca.setId(new ClientAudienceId(f.client().getClientId(), aud.getId()));
    ca.setClient(f.client());
    ca.setAudience(aud);
    clientAudiences.save(ca);
    return new Login(f, redeem(f, webCode(f, new MockHttpSession(), false)));
  }

  Login login() throws Exception {
    return login(AccessTokenFormat.OPAQUE);
  }

  EmailIdentityService.Status request(Login a) throws Exception {
    return json.readValue(
        mvc.perform(a.auth(post(a.path() + "/email-verification/request")))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString(),
        EmailIdentityService.Status.class);
  }

  String code(String id) {
    String value =
        events.findByEventKey(IdentityMailService.TYPE + ":" + id).orElseThrow().getPayload();
    String clear =
        envelope.open(
            value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
    var m = java.util.regex.Pattern.compile("(\\d{8})</strong>").matcher(clear);
    assertTrue(m.find());
    return m.group(1);
  }

  MockHttpServletRequestBuilder confirmation(Login a, String id, String code) {
    return a.auth(post(a.path() + "/email-verification/confirm"))
        .contentType("application/json")
        .content(json.writeValueAsString(Map.of("challengeId", id, "code", code)));
  }

  void cooldown(Login a) {
    jdbc.update(
        "update oidc_user set email_verification_requested_at=? where user_id=?",
        sqlTime(Instant.now().minusSeconds(31)),
        a.id());
  }

  static java.time.LocalDateTime sqlTime(Instant instant) {
    return java.time.LocalDateTime.ofInstant(instant, java.time.ZoneOffset.UTC);
  }

  void grantTime(Login a, Instant time) {
    jdbc.update(
        "update oidc_authorization_grant set authenticated_at=? where id=(select grant_id from"
            + " oidc_token_family where id=?)",
        sqlTime(time),
        family(a.issued()));
  }

  @Test
  void currentEmailHasExplicitUnverifiedStatus() throws Exception {
    var f = fixture(false);
    mvc.perform(
            get("/admin/user/" + f.user().getUserId() + "/email-verification")
                .with(
                    opaqueToken()
                        .attributes(
                            a -> {
                              a.put("sub", f.user().getUserId());
                              a.put("aud", "GLOBAL_ADMIN");
                              a.put("client_id", f.client().getClientId());
                            })
                        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_user"))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("verified").value(false))
        .andExpect(jsonPath("verifiedAt").isEmpty());
  }

  @ParameterizedTest
  @EnumSource(AccessTokenFormat.class)
  void proofIsCurrentScopedAndSingleUseForBothTokenFormats(AccessTokenFormat format)
      throws Exception {
    var a = login(format);
    var s = request(a);
    String otp = code(s.challengeId());
    assertFalse(users.findById(a.id()).orElseThrow().isEmailVerified());
    mvc.perform(a.auth(get("/userinfo")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("email_verified").value(false));
    mvc.perform(confirmation(a, s.challengeId(), otp)).andExpect(status().isNoContent());
    mvc.perform(confirmation(a, s.challengeId(), otp)).andExpect(status().isBadRequest());
    mvc.perform(a.auth(get("/userinfo")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("email_verified").value(true));
    assertEquals(
        true, tokenIntrospection.introspect(a.token(), null).claims().get("email_verified"));
    mvc.perform(a.auth(get(a.path() + "/profile")))
        .andExpect(jsonPath("emailVerified").value(true))
        .andExpect(jsonPath("emailVerifiedAt").isNotEmpty());
    assertNull(request(a).challengeId());
    assertFalse(
        IdentityClaims.forUser(users.findById(a.id()).orElseThrow(), List.of("openid"))
            .containsKey("email_verified"));
  }

  @Test
  void wrongHttpRequestsCommitAttemptLimitWithoutVerifying() throws Exception {
    var a = login();
    var s = request(a);
    String correct = code(s.challengeId());
    for (int i = 1; i <= 5; i++) {
      mvc.perform(confirmation(a, s.challengeId(), "wrong")).andExpect(status().isBadRequest());
      assertEquals(i, records.findById(s.challengeId()).orElseThrow().getAttempts());
    }
    mvc.perform(confirmation(a, s.challengeId(), correct)).andExpect(status().isBadRequest());
    assertNotNull(records.findById(s.challengeId()).orElseThrow().getCancelledAt());
    assertFalse(users.findById(a.id()).orElseThrow().isEmailVerified());
  }

  @Test
  void resendCancelsPriorProofAndEnforcesPersistentQuota() throws Exception {
    var a = login();
    var s = request(a);
    String old = code(s.challengeId());
    mvc.perform(a.auth(post(a.path() + "/email-verification/request")))
        .andExpect(status().isTooManyRequests());
    for (int i = 0; i < 4; i++) {
      cooldown(a);
      s = request(a);
    }
    mvc.perform(
            confirmation(
                a,
                records.findAll().stream()
                    .filter(n -> n.getUserId().equals(a.id()) && n.getCancelledAt() != null)
                    .findFirst()
                    .orElseThrow()
                    .getId(),
                old))
        .andExpect(status().isBadRequest());
    cooldown(a);
    mvc.perform(a.auth(post(a.path() + "/email-verification/request")))
        .andExpect(status().isTooManyRequests());
    assertEquals(5, users.findById(a.id()).orElseThrow().getEmailVerificationRequestCount());
    jdbc.update(
        "update oidc_user set email_verification_window_started_at=? where user_id=?",
        sqlTime(Instant.now().minusSeconds(3601)),
        a.id());
    assertNotNull(request(a).challengeId());
    assertEquals(1, users.findById(a.id()).orElseThrow().getEmailVerificationRequestCount());
  }

  @Test
  void expiredPurposeAndOwnershipCannotBeReused() throws Exception {
    var a = login();
    var b = login();
    var s = request(a);
    String otp = code(s.challengeId());
    mvc.perform(confirmation(b, s.challengeId(), otp)).andExpect(status().isBadRequest());
    mvc.perform(b.auth(post(a.path() + "/email-verification/request")))
        .andExpect(status().isForbidden());
    mvc.perform(
            b.auth(post(a.path() + "/email-verification/confirm"))
                .contentType("application/json")
                .content(
                    json.writeValueAsString(Map.of("challengeId", s.challengeId(), "code", otp))))
        .andExpect(status().isForbidden());
    assertFalse(messages.verifyMfa(s.challengeId(), a.id(), otp));
    var mfa = messages.createMfa(a.id(), a.f().user().getEmail(), Instant.now().plusSeconds(179));
    mvc.perform(confirmation(a, mfa, "12345678")).andExpect(status().isBadRequest());
    jdbc.update(
        "update identity_notification set expires_at=? where id=?",
        sqlTime(Instant.now().minusSeconds(1)),
        s.challengeId());
    mvc.perform(confirmation(a, s.challengeId(), otp)).andExpect(status().isBadRequest());
    assertEquals(0, records.findById(s.challengeId()).orElseThrow().getAttempts());
  }

  @Test
  void refreshCannotMakeOldAuthenticationRecentAndOfflineGrantIsInsufficient() throws Exception {
    var a = login();
    grantTime(a, Instant.now().minusSeconds(301));
    mvc.perform(a.auth(post(a.path() + "/email-verification/request")))
        .andExpect(status().isForbidden());
    var refreshed = new Login(a.f(), refresh(a.f(), a.issued()));
    mvc.perform(refreshed.auth(post(a.path() + "/email-verification/request")))
        .andExpect(status().isForbidden());
    grantTime(a, Instant.now().plusSeconds(60));
    mvc.perform(refreshed.auth(post(a.path() + "/email-verification/request")))
        .andExpect(status().isForbidden());
    grantTime(a, Instant.now());
    jdbc.update(
        "update oidc_op_client_binding set revoked_at=? where id=?",
        sqlTime(Instant.now()),
        bindingFor(family(a.issued())));
    mvc.perform(refreshed.auth(post(a.path() + "/email-verification/request")))
        .andExpect(status().isForbidden());
    assertTrue(tokenIntrospection.introspect(refreshed.token(), null).active());
  }

  @ParameterizedTest
  @EnumSource(AccessTokenFormat.class)
  void addressChangeRevokesCredentialsAndInvalidatesOldProofWithoutResettingQuota(
      AccessTokenFormat format) throws Exception {
    var a = login(format);
    var s = request(a);
    String old = code(s.challengeId());
    mvc.perform(confirmation(a, s.challengeId(), old)).andExpect(status().isNoContent());
    String email = "changed-" + UUID.randomUUID() + "@example.test";
    mvc.perform(
            a.auth(put(a.path() + "/email"))
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("email", email))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("currentSessionRevoked").value(true));
    var u = users.findById(a.id()).orElseThrow();
    assertEquals(email, u.getEmail());
    assertFalse(u.isEmailVerified());
    assertNull(u.getEmailVerifiedAt());
    assertEquals(s.emailVersion() + 1, u.getEmailVersion());
    assertEquals(1, u.getEmailVerificationRequestCount());
    assertFalse(tokenIntrospection.introspect(a.token(), null).active());
    assertThrows(RuntimeException.class, () -> refresh(a.f(), a.issued()));
    mvc.perform(a.auth(get(a.path() + "/email-verification"))).andExpect(status().isUnauthorized());
    u.setEmail(a.f().user().getEmail());
    users.save(u);
    assertFalse(users.findById(a.id()).orElseThrow().isEmailVerified());
    assertFalse(emails.confirm(a.id(), s.challengeId(), old));
  }

  @Test
  void stalePendingMailIsSuppressedAfterAddressVersionChanges() throws Exception {
    var a = login();
    var s = request(a);
    var u = users.findById(a.id()).orElseThrow();
    String old = u.getEmail();
    u.setEmail("away@example.test");
    u.setEmail(old);
    users.save(u);
    var e = events.findByEventKey(IdentityMailService.TYPE + ":" + s.challengeId()).orElseThrow();
    assertEquals(
        OutboxStore.Result.suppressed("MAIL_NO_LONGER_VALID"),
        messages.deliver(
            new OutboxStore.Delivery(
                e.getId(),
                e.getEventType(),
                e.getPayload(),
                "lease",
                e.getAttempts(),
                e.getEventKey())));
    assertFalse(emails.confirm(a.id(), s.challengeId(), code(s.challengeId())));
  }

  @Test
  void onlyOneConcurrentConfirmationConsumesTheProof() throws Exception {
    var a = login();
    var s = request(a);
    String otp = code(s.challengeId());
    try (var pool = Executors.newFixedThreadPool(2)) {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<Boolean>>();
      for (int i = 0; i < 2; i++)
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return emails.confirm(a.id(), s.challengeId(), otp);
                }));
      start.countDown();
      int accepted = 0;
      for (var task : tasks) if (task.get(120, TimeUnit.SECONDS)) accepted++;
      assertEquals(1, accepted);
    }
  }

  @Test
  void unchangedInvalidAndTakenAddressesDoNotRevokeOrBypassRecentAuth() throws Exception {
    var a = login();
    var b = login();
    mvc.perform(
            a.auth(put(a.path() + "/email"))
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("email", a.f().user().getEmail()))))
        .andExpect(jsonPath("currentSessionRevoked").value(false));
    for (String email : List.of("bad", "Name <a@example.test>", "a@example.test,b@example.test"))
      mvc.perform(
              a.auth(put(a.path() + "/email"))
                  .contentType("application/json")
                  .content(json.writeValueAsString(Map.of("email", email))))
          .andExpect(status().isBadRequest());
    mvc.perform(
            a.auth(put(a.path() + "/email"))
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("email", b.f().user().getEmail()))))
        .andExpect(status().isConflict());
    grantTime(a, Instant.now().minusSeconds(301));
    mvc.perform(
            a.auth(put(a.path() + "/email"))
                .contentType("application/json")
                .content("{\"email\":\"other@example.test\"}"))
        .andExpect(status().isForbidden());
    assertTrue(tokenIntrospection.introspect(a.token(), null).active());
  }

  @Test
  void requestingVerificationDoesNotCancelAnIndependentMfaChallengeOrVerifyOnDelivery()
      throws Exception {
    var a = login();
    var mfa = messages.createMfa(a.id(), a.f().user().getEmail(), Instant.now().plusSeconds(179));
    var s = request(a);
    var event =
        events.findByEventKey(IdentityMailService.TYPE + ":" + s.challengeId()).orElseThrow();
    when(mail.send(any())).thenReturn(EmailResult.success("fixture", "accepted"));
    assertTrue(
        messages
            .deliver(
                new OutboxStore.Delivery(
                    event.getId(),
                    event.getEventType(),
                    event.getPayload(),
                    "lease",
                    1,
                    event.getEventKey()))
            .success());
    assertFalse(users.findById(a.id()).orElseThrow().isEmailVerified());
    assertNull(records.findById(mfa).orElseThrow().getCancelledAt());
    assertFalse(event.getPayload().contains(s.email()));
  }

  @Test
  void unboundCodeAndMissingAddressCannotRequestProof() throws Exception {
    var bound = login();
    var unbound = new Login(bound.f(), exchange(bound.f()));
    mvc.perform(unbound.auth(post(unbound.path() + "/email-verification/request")))
        .andExpect(status().isForbidden());
    var user = users.findById(bound.id()).orElseThrow();
    user.setEmail(null);
    users.save(user);
    mvc.perform(bound.auth(post(bound.path() + "/email-verification/request")))
        .andExpect(status().isConflict());
  }

  @Test
  void superadminChangesAnotherIdentityButCannotConfirmOnItsBehalf() throws Exception {
    var a = login();
    var b = login();
    var s = request(b);
    mvc.perform(
            a.auth(post(b.path() + "/email-verification/confirm"))
                .contentType("application/json")
                .content(
                    json.writeValueAsString(
                        Map.of("challengeId", s.challengeId(), "code", code(s.challengeId())))))
        .andExpect(status().isForbidden());
    mvc.perform(
            a.auth(put("/admin/users/" + b.id()))
                .contentType("application/json")
                .content("{\"email\":\"admin-changed-" + UUID.randomUUID() + "@example.test\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("emailVerified").value(false));
    assertNotNull(records.findById(s.challengeId()).orElseThrow().getCancelledAt());
    assertTrue(tokenIntrospection.introspect(a.token(), null).active());
    assertFalse(tokenIntrospection.introspect(b.token(), null).active());
  }

  @Test
  void simultaneousRequestsAndAddressChangeSerializeAtTheUser() throws Exception {
    var a = login();
    try (var pool = Executors.newFixedThreadPool(2)) {
      var start = new CountDownLatch(1);
      var tasks = new ArrayList<Future<Integer>>();
      for (int i = 0; i < 2; i++)
        tasks.add(
            pool.submit(
                () -> {
                  start.await();
                  return mvc.perform(a.auth(post(a.path() + "/email-verification/request")))
                      .andReturn()
                      .getResponse()
                      .getStatus();
                }));
      start.countDown();
      var statuses = new ArrayList<Integer>();
      for (var task : tasks) statuses.add(task.get(120, TimeUnit.SECONDS));
      Collections.sort(statuses);
      assertEquals(List.of(200, 429), statuses);
      String challenge =
          records.findAll().stream()
              .filter(n -> n.getUserId().equals(a.id()))
              .findFirst()
              .orElseThrow()
              .getId();
      String otp = code(challenge);
      var race = new CountDownLatch(1);
      var confirm =
          pool.submit(
              () -> {
                race.await();
                return emails.confirm(a.id(), challenge, otp);
              });
      var change =
          pool.submit(
              () -> {
                race.await();
                return mvc.perform(
                        a.auth(put(a.path() + "/email"))
                            .contentType("application/json")
                            .content("{\"email\":\"race-" + UUID.randomUUID() + "@example.test\"}"))
                    .andReturn()
                    .getResponse()
                    .getStatus();
              });
      race.countDown();
      confirm.get(120, TimeUnit.SECONDS);
      assertEquals(200, change.get(120, TimeUnit.SECONDS));
      assertFalse(users.findById(a.id()).orElseThrow().isEmailVerified());
    }
  }

  @Test
  void ordinaryOwnerCanVerifyWithoutAdministrativePrivileges() throws Exception {
    var a = login();
    userRoles.deleteAll(userRoles.findByIdUserId(a.id()));
    assertNotNull(request(a).challengeId());
    mvc.perform(a.auth(get("/admin/users"))).andExpect(status().isForbidden());
    mvc.perform(
            a.auth(put(a.path() + "/email"))
                .contentType("application/json")
                .content("{\"email\":\"owner-" + UUID.randomUUID() + "@example.test\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("currentSessionRevoked").value(true));
  }
}
