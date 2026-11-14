package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.OutboxEvent;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.service.*;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.sendmail.EmailResult;
import java.time.Instant;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.ResultActions;

class EmailLoginTest extends BrowserSessionTestSupport {
  @Autowired GlobalSecurityPolicyRepository policies;
  @Autowired OutboxEventRepository events;
  @Autowired IdentityNotificationRepository records;
  @Autowired SecretEnvelope envelope;
  @Autowired es.construk.authserver.security.AccountSecurityService accountSecurity;

  @BeforeEach
  void on() {
    events.deleteAll();
    records.deleteAll();
    reset(mail);
    when(mail.send(any())).thenReturn(EmailResult.success("fixture", "accepted"));
    enable(true);
  }

  void enable(boolean on) {
    var row =
        policies
            .findById((short) 1)
            .orElseGet(() -> GlobalSecurityPolicyEntity.builder().id((short) 1).build());
    row.setEmailLoginEnabled(on);
    policies.save(row);
  }

  @AfterEach
  void off() {
    enable(false);
  }

  Fixture verified() throws Exception {
    var f = fixture(false);
    var user = users.findById(f.user().getUserId()).orElseThrow();
    user.setVerifiedEmailVersion(user.getEmailVersion());
    user.setEmailVerifiedAt(Instant.now());
    users.save(user);
    return f;
  }

  String page(Fixture f, MockHttpSession browser) throws Exception {
    String location =
        mvc.perform(authorize(f, browser, "login"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    return transactionId(location);
  }

  ResultActions call(MockHttpSession browser, String path, String tx, String body)
      throws Exception {
    return mvc.perform(
        post("/auth-server/login/email/" + path)
            .contextPath("/auth-server")
            .session(browser)
            .with(csrf())
            .param("transaction_id", tx)
            .contentType("application/json")
            .content(body));
  }

  ResultActions offered(MockHttpSession browser, String tx) throws Exception {
    return mvc.perform(
        get("/auth-server/login/email/status")
            .contextPath("/auth-server")
            .session(browser)
            .param("transaction_id", tx));
  }

  @Autowired EmailLoginOverrideRepository scopes;

  @Test
  void anAppOrClientSwitchTurnsItOffOnlyThere() throws Exception {
    var f = verified();
    var browser = new MockHttpSession();
    String tx = page(f, browser);
    offered(browser, tx).andExpect(content().json("{\"enabled\":true}"));
    String appKey = AdminEmailLoginService.key("app", f.client().getApp().getCode());
    String clientKey = AdminEmailLoginService.key("client", f.client().getClientId());
    var row = new es.construk.authserver.jpa.entity.EmailLoginOverride();
    row.setScopeKey(appKey);
    row.setEnabled(false);
    try {
      scopes.save(row);
      offered(browser, tx).andExpect(content().json("{\"enabled\":false}"));
      call(browser, "request", tx, "{\"identifier\":\"" + f.user().getUsername() + "\"}")
          .andExpect(status().isNotFound());
      var client = new es.construk.authserver.jpa.entity.EmailLoginOverride();
      client.setScopeKey(clientKey);
      client.setEnabled(true);
      scopes.save(client);
      offered(browser, tx).andExpect(content().json("{\"enabled\":true}"));
    } finally {
      scopes.deleteAllById(List.of(appKey, clientKey));
    }
  }

  String sentCode() {
    var all = events.findAll();
    assertEquals(1, all.size());
    OutboxEvent event = all.get(0);
    String id = event.getEventKey().substring(IdentityMailService.TYPE.length() + 1);
    String value = event.getPayload();
    String clear =
        envelope.open(
            value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
    var matcher = Pattern.compile("(\\d{8})</strong>").matcher(clear);
    assertTrue(matcher.find(), clear);
    return matcher.group(1);
  }

  @Test
  void disabledIsInvisible() throws Exception {
    enable(false);
    var f = verified();
    var browser = new MockHttpSession();
    String tx = page(f, browser);
    offered(browser, tx).andExpect(status().isOk()).andExpect(content().json("{\"enabled\":false}"));
    call(browser, "request", tx, "{\"identifier\":\"" + f.user().getUsername() + "\"}")
        .andExpect(status().isNotFound());
    call(browser, "verify", tx, "{\"code\":\"12345678\"}").andExpect(status().isNotFound());
    assertTrue(events.findAll().isEmpty());
  }

  @Test
  void withoutALoginTransactionNothingWorks() throws Exception {
    mvc.perform(get("/auth-server/login/email/status").contextPath("/auth-server"))
        .andExpect(content().json("{\"enabled\":false}"));
    for (String path : new String[] {"request", "verify"})
      mvc.perform(
              post("/auth-server/login/email/" + path)
                  .contextPath("/auth-server")
                  .with(csrf())
                  .contentType("application/json")
                  .content("{\"identifier\":\"a\",\"code\":\"12345678\"}"))
          .andExpect(status().isUnauthorized());
  }

  @Autowired IdentityMailService identityMail;

  @Test
  void emailCodeQuotaIsSharedAcrossLoginRequests() throws Exception {
    var f = verified();
    String userId = f.user().getUserId();
    String email = f.user().getEmail();
    String clientId = f.client().getClientId();
    for (int i = 0; i < 3; i++) {
      String issued =
          identityMail.createLoginCode(userId, email, Instant.now().plusSeconds(300), clientId);
      assertNotNull(issued);
      identityMail.cancel(issued);
    }
    assertNull(identityMail.createLoginCode(userId, email, Instant.now().plusSeconds(300), clientId));
    assertEquals(3, records.count());
  }

  @Test
  void aMailedCodeSignsTheUserInWithASingleWeakFactor() throws Exception {
    var f = verified();
    var browser = new MockHttpSession();
    String tx = page(f, browser);
    call(browser, "request", tx, "{\"identifier\":\"" + f.user().getEmail().toUpperCase() + "\"}")
        .andExpect(status().isOk())
        .andExpect(content().json("{\"sent\":true}"));
    String code = sentCode();
    assertEquals(8, code.length());
    var done =
        call(browser, "verify", tx, "{\"code\":\" " + code + " \"}")
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.continue").value(org.hamcrest.Matchers.startsWith("/auth-server/authorize")))
            .andReturn();
    var session = (MockHttpSession) done.getRequest().getSession(false);
    var evidence = AuthenticationEvidence.get(session);
    assertEquals(List.of("otp"), evidence.methods());
    assertFalse(evidence.methods().contains("mfa"));
    // The code is single use.
    call(browser, "verify", tx, "{\"code\":\"" + code + "\"}")
        .andExpect(status().isUnauthorized());
  }

  @Test
  void unknownUnverifiedAndEligibleAccountsLookTheSame() throws Exception {
    var f = fixture(false); // e-mail not verified
    var browser = new MockHttpSession();
    String tx = page(f, browser);
    String same = null;
    for (String id : new String[] {"nobody-at-all", f.user().getUsername(), f.user().getEmail()}) {
      var body =
          call(browser, "request", tx, "{\"identifier\":\"" + id + "\"}")
              .andExpect(status().isOk())
              .andReturn()
              .getResponse()
              .getContentAsString();
      if (same == null) same = body;
      assertEquals(same, body);
      // A new identifier inside the cooldown is ignored as well, again silently.
    }
    assertTrue(events.findAll().isEmpty());
    call(browser, "verify", tx, "{\"code\":\"12345678\"}").andExpect(status().isUnauthorized());
  }

  @Test
  void aNewRequestInsideTheCooldownSendsNothingMore() throws Exception {
    var f = verified();
    var browser = new MockHttpSession();
    String tx = page(f, browser);
    String body = "{\"identifier\":\"" + f.user().getUsername() + "\"}";
    call(browser, "request", tx, body).andExpect(status().isOk());
    call(browser, "request", tx, body).andExpect(status().isOk());
    String code = sentCode();
    call(browser, "verify", tx, "{\"code\":\"" + code + "\"}").andExpect(status().isOk());
  }

  @Test
  void fiveWrongCodesBurnTheChallenge() throws Exception {
    var f = verified();
    var browser = new MockHttpSession();
    String tx = page(f, browser);
    call(browser, "request", tx, "{\"identifier\":\"" + f.user().getUsername() + "\"}")
        .andExpect(status().isOk());
    String code = sentCode();
    String wrong = code.equals("00000000") ? "11111111" : "00000000";
    for (int i = 0; i < 5; i++)
      call(browser, "verify", tx, "{\"code\":\"" + wrong + "\"}")
          .andExpect(status().isUnauthorized());
    call(browser, "verify", tx, "{\"code\":\"" + code + "\"}").andExpect(status().isUnauthorized());
    assertNull(AuthenticationEvidence.get(browser));
  }

  @Test
  void aLockedAccountGetsNoCode() throws Exception {
    var f = verified();
    var browser = new MockHttpSession();
    String tx = page(f, browser);
    for (int i = 0; i < 12; i++)
      accountSecurity.onMfaFailure(
          f.user().getUserId(), f.client().getClientId(), "203.0.113.9", "test");
    call(browser, "request", tx, "{\"identifier\":\"" + f.user().getUsername() + "\"}")
        .andExpect(status().isOk());
    assertTrue(events.findAll().isEmpty());
  }
}
