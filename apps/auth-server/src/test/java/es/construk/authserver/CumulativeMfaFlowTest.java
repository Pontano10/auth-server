package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.MfaPolicyEntity;
import es.construk.authserver.jpa.repository.MfaPolicyRepository;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.security.Totp;
import es.construk.authserver.service.mail.IdentityMailService;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import tools.jackson.databind.ObjectMapper;

/**
 * Cumulative MFA: a client that asks for two factors gets two different ones, one after the
 * other, and the person may pick which method to use for each step.
 */
class CumulativeMfaFlowTest extends BrowserSessionTestSupport {
  @Autowired ObjectMapper json;
  @Autowired MfaPolicyRepository mfaPolicies;
  @Autowired OutboxEventRepository events;
  @Autowired SecretEnvelope envelope;

  String sentCode() {
    var all = events.findAll();
    assertFalse(all.isEmpty(), "a code was mailed");
    var event = all.get(all.size() - 1);
    String id = event.getEventKey().substring(IdentityMailService.TYPE.length() + 1);
    String value = event.getPayload();
    String clear =
        envelope.open(value.substring(value.indexOf(':') + 1), "auth-server/identity-mail/v1/" + id);
    var matcher = Pattern.compile("(\\d{6})</strong>").matcher(clear);
    assertTrue(matcher.find(), clear);
    return matcher.group(1);
  }

  /** A signed-in person with an authenticator app, and their TOTP secret. */
  record Enrolled(Fixture f, String secret) {}

  Enrolled withTotp() throws Exception {
    var f = fixture(false);
    adminAudience(f);
    var issued = redeem(f, webCode(f, new MockHttpSession(), false));
    String bearer = "Bearer " + issued.get("access_token");
    String id = f.user().getUserId();
    String body =
        mvc.perform(
                post("/admin/user/" + id + "/totp/enroll")
                    .header("Authorization", bearer)
                    .contentType("application/json")
                    .content("{}"))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String secret = json.readTree(body).path("secret").asString();
    mvc.perform(
            post("/admin/user/" + id + "/totp/confirm")
                .header("Authorization", bearer)
                .contentType("application/json")
                .content(
                    "{\"code\":\"" + Totp.codeAt(secret, Instant.now().getEpochSecond()) + "\"}"))
        .andExpect(status().isOk());
    return new Enrolled(f, secret);
  }

  void twoFactorsFor(Fixture f) {
    var row = new MfaPolicyEntity();
    row.setScopeKey("client:" + f.client().getClientId());
    row.setRequireMfa(true);
    row.setFactors(2);
    mfaPolicies.save(row);
  }

  /**
   * Signs in and answers every factor asked; {@code pick} is the method chosen on the first
   * verification page (null keeps the suggested one). Returns the methods asked, in order.
   */
  List<String> signIn(Enrolled e, MockHttpSession browser, String pick, List<String> steps)
      throws Exception {
    List<String> asked = new ArrayList<>();
    String location =
        mvc.perform(authorize(e.f(), browser, "login")).andReturn().getResponse().getRedirectedUrl();
    location =
        mvc.perform(loginFor(e.f(), browser, location)).andReturn().getResponse().getRedirectedUrl();
    long step = Instant.now().getEpochSecond() + Totp.STEP_SECONDS;
    for (int i = 0; i < 12; i++) {
      if (location.startsWith("https://client.test/cb")) {
        steps.add(location);
        return asked;
      }
      if (location.contains("/consent")) {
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
      } else if (location.contains("/mfa")) {
        assertFalse(location.contains("nofactor"), location);
        String flow = transactionId(location);
        events.deleteAll();
        var page =
            mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
                .andReturn()
                .getResponse();
        assertEquals(200, page.getStatus(), location + " -> " + page.getRedirectedUrl());
        if (pick != null && asked.isEmpty()) {
          String back =
              mvc.perform(
                      post("/auth-server/mfa/choose")
                          .contextPath("/auth-server")
                          .session(browser)
                          .with(csrf())
                          .contentType("application/x-www-form-urlencoded")
                          .param("transaction_id", flow)
                          .param("method", pick))
                  .andExpect(status().isFound())
                  .andReturn()
                  .getResponse()
                  .getRedirectedUrl();
          mvc.perform(get(URI.create(back)).contextPath("/auth-server").session(browser))
              .andExpect(status().isOk());
        }
        String options =
            mvc.perform(
                    get("/auth-server/mfa/options")
                        .contextPath("/auth-server")
                        .session(browser)
                        .param("transaction_id", flow))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        steps.add(options);
        String method =
            json.readTree(
                    mvc.perform(
                            get("/auth-server/mfa/status")
                                .contextPath("/auth-server")
                                .session(browser)
                                .param("transaction_id", flow))
                        .andReturn()
                        .getResponse()
                        .getContentAsString())
                .path("method")
                .asString();
        asked.add(method);
        String code =
            "TOTP".equals(method) ? Totp.codeAt(e.secret(), step) : sentCode();
        location =
            mvc.perform(
                    post("/auth-server/mfa/verify")
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .contentType("application/x-www-form-urlencoded")
                        .param("transaction_id", flow)
                        .param("code", code))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
        assertFalse(location.contains("error="), location);
      } else
        location =
            mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
    }
    throw new AssertionError(location);
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> claims(Fixture f, String callback) throws Exception {
    String code =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(callback)
            .build()
            .getQueryParams()
            .getFirst("code");
    String idToken = (String) redeem(f, code).get("id_token");
    return json.readValue(Base64.getUrlDecoder().decode(idToken.split("\\.")[1]), Map.class);
  }

  @Test
  void twoFactorsAreAskedOneAfterTheOtherAndNeverTheSameTwice() throws Exception {
    var e = withTotp();
    twoFactorsFor(e.f());
    List<String> steps = new ArrayList<>();
    var asked = signIn(e, new MockHttpSession(), null, steps);
    assertEquals(List.of("TOTP", "EMAIL_CODE"), asked, "best method first, then the next one");
    assertTrue(steps.get(0).contains("\"step\":1,\"total\":2"), steps.get(0));
    assertTrue(steps.get(1).contains("\"step\":2,\"total\":2"), steps.get(1));
    assertFalse(steps.get(1).contains("\"id\":\"TOTP\""), "a proven factor is not offered again");
    @SuppressWarnings("unchecked")
    var amr = (List<String>) claims(e.f(), steps.get(steps.size() - 1)).get("amr");
    assertTrue(amr.containsAll(List.of("pwd", "mfa", "otp", "urn:construk:amr:totp")), amr.toString());
  }

  @Test
  void thePersonPicksTheMethodForAStep() throws Exception {
    var e = withTotp();
    twoFactorsFor(e.f());
    // Turning on the app made it the person's own floor: the mailed code cannot be the first.
    List<String> steps = new ArrayList<>();
    assertEquals(
        List.of("TOTP", "EMAIL_CODE"), signIn(e, new MockHttpSession(), "EMAIL_CODE", steps));
    assertFalse(steps.get(0).contains("\"id\":\"EMAIL_CODE\""), steps.get(0));
    // Without that personal choice, the person picks freely among the accepted methods. A new
    // account, because a TOTP time step is accepted only once and the first one is spent.
    var free = withTotp();
    twoFactorsFor(free.f());
    var user = users.findById(free.f().user().getUserId()).orElseThrow();
    user.setRequireMfa(false);
    users.save(user);
    steps.clear();
    assertEquals(
        List.of("EMAIL_CODE", "TOTP"), signIn(free, new MockHttpSession(), "EMAIL_CODE", steps));
    assertTrue(steps.get(0).contains("\"id\":\"EMAIL_CODE\""), steps.get(0));
  }

  @Test
  void aMinimumLevelLeavesTheMailedCodeOut() throws Exception {
    var e = withTotp();
    var row = new MfaPolicyEntity();
    row.setScopeKey("client:" + e.f().client().getClientId());
    row.setRequireMfa(true);
    row.setMinLevel(2);
    mfaPolicies.save(row);
    List<String> steps = new ArrayList<>();
    var asked = signIn(e, new MockHttpSession(), "EMAIL_CODE", steps);
    assertEquals(List.of("TOTP"), asked, "the weak pick is ignored");
    assertFalse(steps.get(0).contains("EMAIL_CODE"), steps.get(0));
  }

  @Test
  void theMethodPagesNeedASignInInProgress() throws Exception {
    // Signed in to the portal, but no sign-in to an application waits for a second factor.
    var someone = user("someone");
    mvc.perform(get("/mfa/options").with(someone)).andExpect(status().isUnauthorized());
    mvc.perform(get("/mfa/options").with(someone).session(new MockHttpSession()))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/mfa/status").with(someone).session(new MockHttpSession()))
        .andExpect(status().isUnauthorized());
    mvc.perform(post("/mfa/resend").with(someone).with(csrf()).session(new MockHttpSession()))
        .andExpect(status().isUnauthorized());
    for (var session : new MockHttpSession[] {null, new MockHttpSession()}) {
      var choose =
          post("/mfa/choose")
              .with(someone)
              .with(csrf())
              .contentType("application/x-www-form-urlencoded")
              .param("method", "TOTP");
      if (session != null) choose = choose.session(session);
      mvc.perform(choose).andExpect(redirectedUrl("/login.html?error=session"));
    }
    mvc.perform(get("/mfa").with(someone).session(new MockHttpSession()))
        .andExpect(redirectedUrl("/login.html?error=session"));
    mvc.perform(
            post("/mfa/verify")
                .with(someone)
                .with(csrf())
                .session(new MockHttpSession())
                .param("code", "123456"))
        .andExpect(redirectedUrl("/login.html?error=session"));
  }
}
