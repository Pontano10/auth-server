package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.repository.AuditLogRepository;
import es.construk.authserver.service.AuthLoginEventService;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

class RiskStepUpTest extends BrowserSessionTestSupport {
  @Autowired AuthLoginEventService loginEvents;
  @Autowired AuditLogRepository auditLog;
  @Autowired es.construk.authserver.security.AccountSecurityService accountSecurity;
  @Autowired es.construk.authserver.security.SecurityPolicyService securityPolicies;

  private String verifiedUser(boolean verified) throws Exception {
    var f = fixture(false);
    String id = f.user().getUserId();
    var u = users.findById(id).orElseThrow();
    u.setEmail("risk-" + id + "@example.test");
    if (verified) {
      u.setVerifiedEmailVersion(u.getEmailVersion());
      u.setEmailVerifiedAt(Instant.now());
    }
    users.save(u);
    return id;
  }

  @Test
  void onlyABrowserAndANetworkBothUnseenAreChallenged() throws Exception {
    String id = verifiedUser(true);
    String client = fixture(false).client().getClientId();
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "Firefox/130"), "first sign-in");
    loginEvents.logSuccessLogin(id, client, "10.0.0.1", "Firefox/130", null, null, null);
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "Firefox/130"));
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.2", "Firefox/130"), "same browser");
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "Safari/18"), "same network");
    assertFalse(loginEvents.requireRiskStepUp(id, null, "Safari/18"), "no address, no judgement");
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.9", null), "no browser, no judgement");
    assertTrue(loginEvents.requireRiskStepUp(id, "10.0.0.9", "Safari/18"));
    assertTrue(
        auditLog.findAll().stream()
            .anyMatch(a -> "RISK_STEP_UP".equals(a.getAction()) && id.equals(a.getTargetId())));
    loginEvents.logSuccessLogin(id, client, "10.0.0.9", "Safari/18", null, null, null);
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.9", "Safari/18"), "now it is known");
  }

  @Test
  void withoutAVerifiedMailboxNothingIsAskedAndUnknownUsersAreIgnored() throws Exception {
    String id = verifiedUser(false);
    String client = fixture(false).client().getClientId();
    loginEvents.logSuccessLogin(id, client, "10.0.0.1", "Firefox/130", null, null, null);
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.9", "Safari/18"));
    assertFalse(loginEvents.requireRiskStepUp("no-such-user", "10.0.0.9", "Safari/18"));
  }

  @Test
  void passwordsGuessedFromManyAddressesBlockUnknownNetworksButNotTheOwnersOwn() throws Exception {
    String id = verifiedUser(false);
    String client = fixture(false).client().getClientId();
    var policy = securityPolicies.forClient(client);
    assertTrue(policy.maxPwdAttempts() > 0 && policy.lockPwdMinutes() > 0, "lock enabled by default");
    int threshold = policy.maxPwdAttempts() * 3;
    loginEvents.logSuccessLogin(id, client, "10.0.0.1", "Firefox/130", null, null, null);

    for (int i = 0; i < threshold - 1; i++)
      loginEvents.logEvent(id, client, "PASSWORD", false, "BAD_PASSWORD", "10.9.0." + i, "curl/8");
    assertEquals(
        threshold - 1,
        loginEvents.passwordFailuresSince(id, Instant.now().minusSeconds(60)));
    assertFalse(accountSecurity.isPwdGuessingBlocked(id, client, "10.9.9.9"), "below the threshold");

    loginEvents.logEvent(id, client, "PASSWORD", false, "BAD_PASSWORD", "10.9.1.1", "curl/8");
    assertTrue(accountSecurity.isPwdGuessingBlocked(id, client, "10.9.9.9"), "unknown network");
    assertTrue(accountSecurity.isPwdGuessingBlocked(id, client, null), "no address is not known");
    assertFalse(accountSecurity.isPwdGuessingBlocked(id, client, "10.0.0.1"), "the owner's network");
    assertTrue(loginEvents.knownNetwork(id, "10.0.0.1"));
    assertFalse(loginEvents.knownNetwork(id, "10.9.9.9"));

    // Old failures stop counting: nothing is recorded in the future.
    assertEquals(0, loginEvents.passwordFailuresSince(id, Instant.now().plusSeconds(60)));
    // Another account is unaffected.
    String other = verifiedUser(false);
    assertFalse(accountSecurity.isPwdGuessingBlocked(other, client, "10.9.9.9"));
  }

  private void withRisk(int burst, boolean automated, Runnable body) {
    Object target = org.springframework.test.util.AopTestUtils.getTargetObject(loginEvents);
    org.springframework.test.util.ReflectionTestUtils.setField(target, "failedBurst", burst);
    org.springframework.test.util.ReflectionTestUtils.setField(target, "automatedAgents", automated);
    try {
      body.run();
    } finally {
      org.springframework.test.util.ReflectionTestUtils.setField(target, "failedBurst", 0);
      org.springframework.test.util.ReflectionTestUtils.setField(target, "automatedAgents", false);
    }
  }

  @Test
  void aBurstOfFailedPasswordsChallengesTheNextSignInEvenFromAKnownBrowser() throws Exception {
    String id = verifiedUser(true);
    String client = fixture(false).client().getClientId();
    loginEvents.logSuccessLogin(id, client, "10.0.0.1", "Firefox/130", null, null, null);
    withRisk(
        3,
        false,
        () -> {
          for (int i = 0; i < 2; i++)
            loginEvents.logEvent(id, client, "PASSWORD", false, "BAD_PASSWORD", "10.0.0.50", "Firefox/130");
          assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "Firefox/130"), "below the burst");
          loginEvents.logEvent(id, client, "PASSWORD", false, "BAD_PASSWORD", "10.0.0.51", "Firefox/130");
          assertTrue(loginEvents.requireRiskStepUp(id, "10.0.0.1", "Firefox/130"));
          assertTrue(
              auditLog.findAll().stream()
                  .anyMatch(
                      a ->
                          "RISK_STEP_UP".equals(a.getAction())
                              && id.equals(a.getTargetId())
                              && "FAILED_BURST".equals(a.getDetails())));
        });
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "Firefox/130"), "signal switched off");
  }

  @Test
  void aScriptUserAgentIsChallengedButBrowsersAndMissingAgentsAreNot() throws Exception {
    String id = verifiedUser(true);
    String client = fixture(false).client().getClientId();
    loginEvents.logSuccessLogin(id, client, "10.0.0.1", "curl/8.5.0", null, null, null);
    assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "curl/8.5.0"), "signal off by default");
    withRisk(
        0,
        true,
        () -> {
          assertTrue(loginEvents.requireRiskStepUp(id, "10.0.0.1", "curl/8.5.0"));
          assertTrue(loginEvents.requireRiskStepUp(id, "10.0.0.1", "python-requests/2.32"));
          assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "Mozilla/5.0 Chrome/130"));
          assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", null));
          assertFalse(loginEvents.requireRiskStepUp("no-such-user", "10.0.0.1", "curl/8.5.0"));
        });
  }

  @Test
  void theNewSignalsNeedAVerifiedMailboxToo() throws Exception {
    String id = verifiedUser(false);
    String client = fixture(false).client().getClientId();
    withRisk(
        1,
        true,
        () -> {
          loginEvents.logEvent(id, client, "PASSWORD", false, "BAD_PASSWORD", "10.0.0.50", "curl/8");
          assertFalse(loginEvents.requireRiskStepUp(id, "10.0.0.1", "curl/8"));
        });
  }
}
