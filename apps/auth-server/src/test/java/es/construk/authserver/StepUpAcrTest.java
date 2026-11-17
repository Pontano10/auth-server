package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.repository.IdentityNotificationRepository;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.service.AcrLevels;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.sendmail.EmailResult;
import java.net.URI;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

/** The step-up contract a client relies on: `acr`, `acr_values`, `max_age` and `auth_time`. */
class StepUpAcrTest extends BrowserSessionTestSupport {
  @Autowired ObjectMapper json;
  @Autowired OutboxEventRepository events;
  @Autowired IdentityNotificationRepository records;
  @Autowired SecretEnvelope envelope;
  @Autowired es.construk.authserver.service.AuthLoginEventService loginEvents;

  @BeforeEach
  void mailbox() {
    events.deleteAll();
    records.deleteAll();
    reset(mail);
    when(mail.send(any())).thenReturn(EmailResult.success("fixture", "accepted"));
  }

  String sentCode() {
    var all = events.findAll();
    assertEquals(1, all.size(), "exactly one code was mailed");
    var event = all.get(0);
    String id = event.getEventKey().substring(IdentityMailService.TYPE.length() + 1);
    String value = event.getPayload();
    String clear =
        envelope.open(
            value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
    var matcher = Pattern.compile("(\\d{6})</strong>").matcher(clear);
    assertTrue(matcher.find(), clear);
    return matcher.group(1);
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> idToken(Map<String, Object> issued) throws Exception {
    String payload = ((String) issued.get("id_token")).split("\\.")[1];
    return json.readValue(Base64.getUrlDecoder().decode(payload), Map.class);
  }

  /** User-Agent sent with each request, so the risk signals can judge it; none by default. */
  String agent;

  org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder withAgent(
      org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder request) {
    return agent == null ? request : request.header("User-Agent", agent);
  }

  /** Walks one authorization; answers the mailed code when asked. Returns the final location. */
  String walk(
      Fixture f, MockHttpSession browser, String prompt, String maxAge, String acr, int[] asked)
      throws Exception {
    // The agent travels on every request, as a real browser or script would send it.
    var request = withAgent(authorize(f, browser, prompt));
    if (maxAge != null) request.param("max_age", maxAge);
    if (acr != null) request.param("acr_values", acr);
    String location = mvc.perform(request).andReturn().getResponse().getRedirectedUrl();
    for (int step = 0; step < 10; step++) {
      if (location.startsWith("https://client.test/cb")) return location;
      if (location.contains("login.html")) {
        asked[0]++;
        location =
            mvc.perform(withAgent(loginFor(f, browser, location)))
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      } else if (location.contains("/consent")) {
        location =
            mvc.perform(
                    post("/auth-server/consent/decide")
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .param("decision", "accept")
                        .param("transaction_id", transactionId(location)))
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      } else if (location.contains("/mfa")) {
        asked[1]++;
        String flow = transactionId(location);
        events.deleteAll();
        mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
            .andExpect(status().isOk());
        mvc.perform(
                get("/auth-server/mfa/status")
                    .contextPath("/auth-server")
                    .session(browser)
                    .param("transaction_id", flow))
            .andExpect(jsonPath("method").value("EMAIL_CODE"));
        location =
            mvc.perform(
                    post("/auth-server/mfa/verify")
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .contentType("application/x-www-form-urlencoded")
                        .param("transaction_id", flow)
                        .param("code", sentCode()))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      } else {
        location =
            mvc.perform(
                    withAgent(
                        get(URI.create(location)).contextPath("/auth-server").session(browser)))
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      }
    }
    throw new AssertionError("the flow does not end: " + location);
  }

  Map<String, Object> tokens(Fixture f, String location) throws Exception {
    var params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
    assertNull(params.getFirst("error"), location);
    return idToken(redeem(f, params.getFirst("code")));
  }

  @Test
  void aPasswordAloneIsReportedAsASingleFactorAndNothingElseIsAsked() throws Exception {
    var f = fixture(false);
    int[] asked = new int[2];
    var claims = tokens(f, walk(f, new MockHttpSession(), null, null, null, asked));
    assertEquals(AcrLevels.SINGLE, claims.get("acr"));
    assertEquals(List.of("pwd"), claims.get("amr"));
    assertArrayEquals(new int[] {1, 0}, asked);
  }

  @Test
  void aClientGetsPasswordPlusMailedCodeOnDemandAndRecentAuthentication() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    int[] asked = new int[2];
    long before = Instant.now().getEpochSecond();

    var claims = tokens(f, walk(f, browser, null, "0", AcrLevels.MFA_EMAIL, asked));
    assertEquals(AcrLevels.MFA_EMAIL, claims.get("acr"));
    assertEquals(List.of("pwd", "mfa", "otp"), claims.get("amr"));
    assertTrue(((Number) claims.get("auth_time")).longValue() >= before);
    assertArrayEquals(new int[] {1, 1}, asked, "one password, one code, no loop");

    // The same browser session keeps what it proved: nothing is asked again, with or without
    // the request, and the class reported stays truthful.
    claims = tokens(f, walk(f, browser, null, null, null, asked));
    assertEquals(AcrLevels.MFA_EMAIL, claims.get("acr"));
    claims = tokens(f, walk(f, browser, null, null, AcrLevels.MFA_EMAIL, asked));
    assertEquals(AcrLevels.MFA_EMAIL, claims.get("acr"));
    // A stronger class than the user can reach is a voluntary request: no second code.
    claims = tokens(f, walk(f, browser, null, null, AcrLevels.MFA, asked));
    assertEquals(AcrLevels.MFA_EMAIL, claims.get("acr"));
    assertArrayEquals(new int[] {1, 1}, asked);

    // Demanding recent authentication again repeats both factors and moves auth_time.
    long first = ((Number) claims.get("auth_time")).longValue();
    claims = tokens(f, walk(f, browser, null, "0", AcrLevels.MFA_EMAIL, asked));
    assertArrayEquals(new int[] {2, 2}, asked);
    assertEquals(AcrLevels.MFA_EMAIL, claims.get("acr"));
    assertTrue(((Number) claims.get("auth_time")).longValue() >= first);

    // max_age=0 without the request only repeats the password: the class drops back.
    claims = tokens(f, walk(f, browser, null, "0", null, asked));
    assertArrayEquals(new int[] {3, 2}, asked);
    assertEquals(AcrLevels.SINGLE, claims.get("acr"));
  }

  /**
   * Risk step-up (P2.11) without any MFA policy, over HTTP end to end: password, then the mailed
   * code, then an authorization code whose ID token reports the second factor.
   */
  @Test
  void aRiskSignalAsksForTheMailedCodeAndTheFlowEndsWithACode() throws Exception {
    var f = fixture(false);
    // The risk signals only ask for a code a verified mailbox can receive.
    var u = users.findById(f.user().getUserId()).orElseThrow();
    u.setEmail("risk-" + u.getUserId() + "@example.test");
    u.setVerifiedEmailVersion(u.getEmailVersion());
    u.setEmailVerifiedAt(Instant.now());
    users.save(u);
    Object target = org.springframework.test.util.AopTestUtils.getTargetObject(loginEvents);
    Object riskOn = org.springframework.test.util.ReflectionTestUtils.getField(target, "riskStepUp");
    org.springframework.test.util.ReflectionTestUtils.setField(target, "riskStepUp", true);
    org.springframework.test.util.ReflectionTestUtils.setField(target, "automatedAgents", true);
    agent = "curl/8.5.0";
    try {
      int[] asked = new int[2];
      var claims = tokens(f, walk(f, new MockHttpSession(), null, null, null, asked));
      assertArrayEquals(new int[] {1, 1}, asked, "one password, one code, no loop");
      assertEquals(AcrLevels.MFA_EMAIL, claims.get("acr"));
      assertTrue(((List<?>) claims.get("amr")).contains("otp"), claims.toString());

      // A browser that raises no signal is not asked for the code.
      agent = "Mozilla/5.0 Firefox/130";
      int[] plain = new int[2];
      tokens(f, walk(f, new MockHttpSession(), null, null, null, plain));
      assertArrayEquals(new int[] {1, 0}, plain);
    } finally {
      org.springframework.test.util.ReflectionTestUtils.setField(target, "automatedAgents", false);
      org.springframework.test.util.ReflectionTestUtils.setField(target, "riskStepUp", riskOn);
      agent = null;
    }
  }

  @Test
  void theRequestIsVoluntaryNeverSilentAndBounded() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    int[] asked = new int[2];
    // Unknown values are ignored.
    var claims = tokens(f, walk(f, browser, null, null, "urn:example:gold phr", asked));
    assertEquals(AcrLevels.SINGLE, claims.get("acr"));
    assertArrayEquals(new int[] {1, 0}, asked);

    // prompt=none cannot add a factor silently.
    String location = walk(f, browser, "none", null, AcrLevels.MFA_EMAIL, asked);
    assertTrue(location.contains("error=interaction_required"), location);
    assertArrayEquals(new int[] {1, 0}, asked);

    // An oversized value is a malformed request, reported to the validated redirect URI.
    location = walk(f, browser, null, null, "x".repeat(AcrLevels.MAX_REQUEST_LENGTH + 1), asked);
    assertTrue(location.contains("error=invalid_request"), location);

    // A user with neither TOTP nor a mailbox cannot be stepped up: the request is not honoured
    // and the token says so.
    var other = fixture(false);
    var user = users.findById(other.user().getUserId()).orElseThrow();
    user.setEmail(null);
    users.save(user);
    int[] none = new int[2];
    claims = tokens(other, walk(other, new MockHttpSession(), null, null, AcrLevels.MFA_EMAIL, none));
    assertEquals(AcrLevels.SINGLE, claims.get("acr"));
    assertArrayEquals(new int[] {1, 0}, none);
  }

  @Test
  void levelsFollowTheFactorsActuallyCompleted() {
    assertNull(AcrLevels.of(null));
    assertNull(AcrLevels.of(List.of()));
    assertEquals(AcrLevels.SINGLE, AcrLevels.of(List.of("otp")));
    assertEquals(AcrLevels.SINGLE, AcrLevels.of(List.of("fed", "fedmfa")));
    assertEquals(AcrLevels.MFA_EMAIL, AcrLevels.of(List.of("pwd", "mfa", "otp")));
    assertEquals(
        AcrLevels.MFA_EMAIL, AcrLevels.of(List.of("pwd", "mfa", "urn:construk:amr:recovery_code")));
    assertEquals(AcrLevels.MFA, AcrLevels.of(List.of("pwd", "mfa", "urn:construk:amr:totp")));
    assertEquals(AcrLevels.MFA, AcrLevels.of(List.of("hwk", "mfa", "urn:construk:amr:webauthn")));
    assertEquals(
        AcrLevels.MFA, AcrLevels.of(List.of("pwd", "mfa", "urn:construk:amr:coordinate_card")));
    assertEquals(0, AcrLevels.requested(null));
    assertEquals(0, AcrLevels.requested("  "));
    assertEquals(0, AcrLevels.requested("urn:example:gold"));
    assertEquals(1, AcrLevels.requested(AcrLevels.SINGLE));
    assertEquals(2, AcrLevels.requested(AcrLevels.MFA + " x " + AcrLevels.MFA_EMAIL));
    assertEquals(3, AcrLevels.requested(AcrLevels.MFA));
  }

  @Test
  void discoveryAnnouncesTheClasses() throws Exception {
    mvc.perform(get("/auth-server/.well-known/openid-configuration").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("acr_values_supported[0]").value(AcrLevels.SINGLE))
        .andExpect(jsonPath("acr_values_supported[1]").value(AcrLevels.MFA_EMAIL))
        .andExpect(jsonPath("acr_values_supported[2]").value(AcrLevels.MFA))
        .andExpect(jsonPath("claims_supported").value(org.hamcrest.Matchers.hasItem("acr")));
  }
}
