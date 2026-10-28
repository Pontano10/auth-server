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

  long alerts(String userId) {
    return notifications.findAll().stream()
        .filter(n -> userId.equals(n.getUserId()))
        .filter(n -> IdentityMailService.NEW_SIGN_IN.equals(n.getPurpose()))
        .count();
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
