package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

import java.net.URI;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

/** An own (first-party) client skips the consent screen, never the consent record. */
class FirstPartyConsentTest extends BrowserSessionTestSupport {

  /** Walks one authorization without ever accepting consent; returns where it stops. */
  String walk(Fixture f, MockHttpSession browser, String prompt) throws Exception {
    String location =
        mvc.perform(authorize(f, browser, prompt)).andReturn().getResponse().getRedirectedUrl();
    for (int step = 0; step < 8; step++) {
      if (location.startsWith("https://client.test/cb") || location.contains("/consent"))
        return location;
      location =
          location.contains("login.html")
              ? mvc.perform(loginFor(f, browser, location)).andReturn().getResponse().getRedirectedUrl()
              : mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
                  .andReturn()
                  .getResponse()
                  .getRedirectedUrl();
    }
    throw new AssertionError("the flow does not end: " + location);
  }

  Fixture own(boolean confidential, boolean firstParty) throws Exception {
    var f = fixture(confidential);
    var client = clients.findById(f.client().getClientId()).orElseThrow();
    client.setFirstParty(firstParty);
    clients.save(client);
    consents.deleteAll(
        consents.findAll().stream()
            .filter(c -> c.getUser().getUserId().equals(f.user().getUserId()))
            .toList());
    return f;
  }

  long records(Fixture f) {
    return consents.findAll().stream()
        .filter(
            c ->
                c.getUser().getUserId().equals(f.user().getUserId())
                    && c.getClient().getClientId().equals(f.client().getClientId()))
        .count();
  }

  @Test
  void anOrdinaryClientStillShowsTheScreen() throws Exception {
    var f = own(true, false);
    assertTrue(walk(f, new MockHttpSession(), null).contains("/consent"));
    assertEquals(0, records(f));
  }

  @Test
  void anOwnConfidentialClientSkipsTheScreenAndKeepsTheRecord() throws Exception {
    var f = own(true, true);
    var browser = new MockHttpSession();
    String location = walk(f, browser, null);
    assertTrue(location.startsWith("https://client.test/cb?code="), location);
    assertEquals(1, records(f), "the consent is recorded even though nobody saw a screen");
    // The code is redeemable: the recorded receipt is the one bound to it.
    assertNotNull(
        redeem(
                f,
                org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
                    .build()
                    .getQueryParams()
                    .getFirst("code"))
            .get("access_token"));
    // prompt=consent is still honoured.
    assertTrue(walk(f, browser, "consent").contains("/consent"));
    // prompt=none no longer needs interaction for this client.
    assertTrue(walk(f, browser, "none").startsWith("https://client.test/cb?code="));
  }

  @Test
  void theMarkOnlyCountsForItsOwnClientAndNeverForAPublicOne() throws Exception {
    var marked = own(true, true);
    var other = own(true, false);
    // Another client of another application gains nothing from the first one's mark.
    assertTrue(walk(other, new MockHttpSession(), null).contains("/consent"));
    assertEquals(0, records(other));
    assertTrue(walk(marked, new MockHttpSession(), null).startsWith("https://client.test/cb?code="));

    // A public client cannot prove who it is: a mark left behind is ignored.
    var open = own(false, true);
    assertTrue(walk(open, new MockHttpSession(), null).contains("/consent"));
    assertEquals(0, records(open));
  }

  @Test
  void aRequiredSecondFactorComesBeforeAnyRecord() throws Exception {
    var f = own(true, true);
    var client = clients.findById(f.client().getClientId()).orElseThrow();
    client.setRequireMfa(true);
    client.setMfaMethod("EMAIL_CODE");
    clients.save(client);
    String location =
        mvc.perform(authorize(f, new MockHttpSession(), null)).andReturn().getResponse().getRedirectedUrl();
    var browser = new MockHttpSession();
    location = mvc.perform(authorize(f, browser, null)).andReturn().getResponse().getRedirectedUrl();
    location = mvc.perform(loginFor(f, browser, location)).andReturn().getResponse().getRedirectedUrl();
    for (int step = 0; step < 4 && !location.contains("/mfa"); step++)
      location =
          mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
              .andReturn()
              .getResponse()
              .getRedirectedUrl();
    assertTrue(location.contains("/mfa"), location);
    assertEquals(0, records(f), "no consent is recorded before the sign-in is complete");
  }
}
