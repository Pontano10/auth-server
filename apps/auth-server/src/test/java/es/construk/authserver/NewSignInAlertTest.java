package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.repository.IdentityNotificationRepository;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

class NewSignInAlertTest extends BrowserSessionTestSupport {
  @Autowired AuthLoginEventService loginEvents;
  @Autowired IdentityNotificationRepository notifications;
  @Autowired es.construk.authserver.security.AccountSecurityService accountSecurity;

  long alerts(String userId) {
    return count(userId, IdentityMailService.NEW_SIGN_IN);
  }

  long count(String userId, String purpose) {
    return notifications.findAll().stream()
        .filter(n -> userId.equals(n.getUserId()))
        .filter(n -> purpose.equals(n.getPurpose()))
        .count();
  }

  /** ASVS 6.3.5: right password, failed second step, told once per series of failures. */
  @Test
  void aFailedSecondStepAfterTheRightPasswordIsAnnouncedOncePerSeries() throws Exception {
    var f = fixture(false);
    String id = f.user().getUserId();
    var u = users.findById(id).orElseThrow();
    u.setEmail("mfa-" + id + "@example.test");
    u.setVerifiedEmailVersion(u.getEmailVersion());
    u.setEmailVerifiedAt(Instant.now());
    users.save(u);
    String client = f.client().getClientId();
    String notice = IdentityMailService.SECOND_FACTOR_FAILED;

    accountSecurity.onMfaFailure(id, client, "10.0.0.9", "Firefox/130");
    assertEquals(1, count(id, notice));
    accountSecurity.onMfaFailure(id, client, "10.0.0.9", "Firefox/130");
    assertEquals(1, count(id, notice), "not on every guess");
    accountSecurity.onMfaSuccess(id, client, "10.0.0.9", "Firefox/130");
    accountSecurity.onMfaFailure(id, client, "10.0.0.9", "Firefox/130");
    assertEquals(2, count(id, notice), "a new series after a success");
    // A failure of the e-mail sign-in code has no right password behind it: no notice.
    accountSecurity.onUnauthenticatedMfaFailure(id, client, "10.0.0.9", "Firefox/130");
    assertEquals(2, count(id, notice));
  }

  @Autowired es.construk.authserver.jpa.repository.ClientSecurityPolicyRepository clientPolicies;

  /** ASVS 6.4.5: a sign-in inside the window before expiry warns once per password. */
  @Test
  void aPasswordCloseToExpiryIsRemindedOncePerPassword() throws Exception {
    var f = fixture(false);
    String id = f.user().getUserId();
    String client = f.client().getClientId();
    var u = users.findById(id).orElseThrow();
    u.setEmail("expiry-" + id + "@example.test");
    u.setVerifiedEmailVersion(u.getEmailVersion());
    u.setEmailVerifiedAt(Instant.now());
    u.setPasswordChangedAt(Instant.now().minus(java.time.Duration.ofDays(10)));
    users.save(u);
    String notice = IdentityMailService.PASSWORD_EXPIRING;

    assertFalse(accountSecurity.remindPasswordExpiry(id, client), "no expiry, no reminder");
    var policy = new es.construk.authserver.jpa.entity.ClientSecurityPolicyEntity();
    policy.setClientId(client);
    policy.setPwdMaxAgeDays(30);
    clientPolicies.save(policy);
    assertFalse(accountSecurity.remindPasswordExpiry(id, client), "20 days left: too early");

    u = users.findById(id).orElseThrow();
    u.setPasswordChangedAt(Instant.now().minus(java.time.Duration.ofDays(25)));
    users.save(u);
    assertTrue(accountSecurity.remindPasswordExpiry(id, client));
    assertFalse(accountSecurity.remindPasswordExpiry(id, client), "once per password");
    assertEquals(1, count(id, notice));

    u = users.findById(id).orElseThrow();
    u.setPasswordChangedAt(Instant.now().minus(java.time.Duration.ofDays(31)));
    users.save(u);
    assertFalse(accountSecurity.remindPasswordExpiry(id, client), "already expired: change at sign-in");

    u = users.findById(id).orElseThrow();
    u.setPasswordChangedAt(Instant.now().minus(java.time.Duration.ofDays(26)));
    u.setEmailVerifiedAt(null);
    u.setVerifiedEmailVersion(null);
    users.save(u);
    assertFalse(accountSecurity.remindPasswordExpiry(id, client), "never to an unverified address");
    assertEquals(1, count(id, notice));
  }

  @Test
  void onlyAnUnseenBrowserAfterTheFirstSignInSendsAnAlert() throws Exception {
    var f = fixture(false);
    String id = f.user().getUserId();
    var u = users.findById(id).orElseThrow();
    u.setEmail("alert-" + id + "@example.test");
    u.setVerifiedEmailVersion(u.getEmailVersion());
    u.setEmailVerifiedAt(Instant.now());
    users.save(u);
    String client = f.client().getClientId();

    loginEvents.logSuccessLogin(id, client, "10.0.0.1", "Firefox/130 Linux", null, null, null);
    assertEquals(0, alerts(id), "the first sign-in is not a surprise");
    loginEvents.logSuccessLogin(id, client, "10.0.0.2", "Firefox/130 Linux", null, null, null);
    assertEquals(0, alerts(id), "the same browser from another address is not new");
    loginEvents.logSuccessLogin(id, client, "10.0.0.2", "Safari/18 iPhone", null, null, null);
    assertEquals(1, alerts(id));
    loginEvents.logSuccessLogin(id, client, "10.0.0.3", "Safari/18 iPhone", null, null, null);
    assertEquals(1, alerts(id), "a browser is announced once");
    loginEvents.logSuccessLogin(id, client, "10.0.0.3", null, null, null, null);
    assertEquals(1, alerts(id), "no user agent, no alert");
  }

  @Test
  void anUnverifiedAddressGetsNoAlert() throws Exception {
    var f = fixture(false);
    String id = f.user().getUserId();
    String client = f.client().getClientId();
    loginEvents.logSuccessLogin(id, client, null, "Firefox/130", null, null, null);
    loginEvents.logSuccessLogin(id, client, null, "Chrome/129", null, null, null);
    assertEquals(0, alerts(id));
  }
}
