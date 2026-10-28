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
}
