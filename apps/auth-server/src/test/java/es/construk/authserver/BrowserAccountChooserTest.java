package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import es.construk.authserver.service.BrowserAccountService;
import jakarta.servlet.http.Cookie;
import java.net.URI;
import java.time.Instant;
import java.util.Objects;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;

/** Google-style account chooser: one click while the session lives, the password otherwise. */
class BrowserAccountChooserTest extends BrowserSessionTestSupport {
  private static final ObjectMapper JSON = new ObjectMapper();
  @org.springframework.beans.factory.annotation.Autowired
  private es.construk.authserver.jpa.repository.UserPhotoRepository photos;

  /** Signs in with the password and returns the browser's account cookie. */
  private Cookie signIn(es.construk.authserver.SecurityFlowTestSupport.Fixture f, MockHttpSession browser)
      throws Exception {
    String location = redirect(mvc.perform(authorize(f, browser, null)).andReturn());
    assertTrue(location.contains("login.html"), location);
    location = redirect(mvc.perform(loginFor(f, browser, location)).andReturn());
    Cookie device = null;
    for (int step = 0; step < 6 && !location.startsWith("https://client.test/cb"); step++) {
      MvcResult result =
          mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
              .andReturn();
      Cookie set = result.getResponse().getCookie(BrowserAccountService.COOKIE);
      if (set != null) device = set;
      location = redirect(result);
      if (location.contains("/consent"))
        location =
            redirect(
                mvc.perform(
                        post("/auth-server/consent/decide")
                            .contextPath("/auth-server")
                            .session(browser)
                            .with(csrf())
                            .param("decision", "accept")
                            .param("transaction_id", transactionId(location)))
                    .andReturn());
    }
    assertTrue(location.startsWith("https://client.test/cb"), location);
    assertNotNull(device, "the browser learns the account it signed in with");
    assertTrue(device.isHttpOnly());
    assertTrue(device.getMaxAge() > 0, "kept across browser restarts");
    return device;
  }

  private static String redirect(MvcResult result) throws Exception {
    assertEquals(302, result.getResponse().getStatus(), result.getResponse().getContentAsString());
    return Objects.requireNonNull(result.getResponse().getRedirectedUrl());
  }

  private JsonNode cards(MockHttpSession browser, String tx, Cookie device) throws Exception {
    var request =
        get("/auth-server/login/accounts")
            .contextPath("/auth-server")
            .session(browser)
            .param("transaction_id", tx);
    if (device != null) request.cookie(device);
    return JSON.readTree(
            mvc.perform(request)
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString())
        .get("accounts");
  }

  private MvcResult resume(MockHttpSession browser, String tx, Cookie device, String account)
      throws Exception {
    var request =
        post("/auth-server/login/accounts/continue")
            .contextPath("/auth-server")
            .session(browser)
            .with(csrf())
            .param("transaction_id", tx)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"account\":\"" + account + "\"}");
    if (device != null) request.cookie(device);
    return mvc.perform(request).andReturn();
  }

  private String transaction(
      es.construk.authserver.SecurityFlowTestSupport.Fixture f, MockHttpSession browser, String prompt)
      throws Exception {
    String location = redirect(mvc.perform(authorize(f, browser, prompt)).andReturn());
    assertTrue(location.contains("login.html"), location);
    return transactionId(location);
  }

  @Test
  void aCardResumesTheSameSessionAfterTheBrowserIsReopened() throws Exception {
    var f = fixture(false);
    Cookie device = signIn(f, new MockHttpSession());

    // Browser closed and opened again: a new HTTP session, the account cookie survives.
    var reopened = new MockHttpSession();
    String tx = transaction(f, reopened, null);
    JsonNode cards = cards(reopened, tx, device);
    assertEquals(1, cards.size());
    assertEquals(f.user().getUsername(), cards.get(0).get("username").asText());
    assertTrue(cards.get(0).get("signedIn").asBoolean());
    String account = cards.get(0).get("id").asText();
    assertFalse(cards.get(0).get("initials").asText().isBlank());
    assertFalse(cards.get(0).get("photo").asBoolean());

    // A picture shows on the card, only to the browser that remembers the account.
    var picture = new es.construk.authserver.jpa.entity.UserPhoto(f.user().getUserId());
    picture.setContentType("image/png");
    picture.setData(new byte[] {(byte) 0x89, 'P', 'N', 'G'});
    picture.setUpdatedAt(Instant.now());
    photos.saveAndFlush(picture);
    assertTrue(cards(reopened, tx, device).get(0).get("photo").asBoolean());
    mvc.perform(
            get("/auth-server/login/accounts/photo")
                .contextPath("/auth-server")
                .param("account", account)
                .cookie(device))
        .andExpect(status().isOk())
        .andExpect(content().contentType("image/png"));
    mvc.perform(
            get("/auth-server/login/accounts/photo")
                .contextPath("/auth-server")
                .param("account", account)
                .cookie(new Cookie(BrowserAccountService.COOKIE, "C".repeat(43))))
        .andExpect(status().isNotFound());

    // Without the cookie, or with another browser's, nothing is listed or resumed.
    assertEquals(0, cards(reopened, tx, null).size());
    Cookie stranger = new Cookie(BrowserAccountService.COOKIE, "A".repeat(43));
    assertEquals(0, cards(reopened, tx, stranger).size());
    assertEquals(409, resume(reopened, tx, stranger, account).getResponse().getStatus());
    assertEquals(409, resume(reopened, tx, null, account).getResponse().getStatus());

    MvcResult resumed = resume(reopened, tx, device, account);
    assertEquals(200, resumed.getResponse().getStatus());
    String next = JSON.readTree(resumed.getResponse().getContentAsString()).get("continue").asText();
    String location =
        redirect(mvc.perform(get(URI.create(next)).contextPath("/auth-server").session(reopened)).andReturn());
    for (int step = 0; step < 4 && !location.startsWith("https://client.test/cb"); step++)
      location =
          redirect(
              mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(reopened))
                  .andReturn());
    String code =
        UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
    assertNotNull(code, location);
    var issued = redeem(f, code);
    assertNotNull(issued.get("access_token"));
  }

  @Test
  void anEndedSessionOrAFreshSignInRequestAsksForThePassword() throws Exception {
    var f = fixture(false);
    var first = new MockHttpSession();
    Cookie device = signIn(f, first);

    // prompt=login: the card is shown, but only the password continues.
    var browser = new MockHttpSession();
    String fresh = transaction(f, browser, "login");
    JsonNode cards = cards(browser, fresh, device);
    assertFalse(cards.get(0).get("signedIn").asBoolean());
    assertEquals(409, resume(browser, fresh, device, cards.get(0).get("id").asText()).getResponse().getStatus());

    // The OP session ends (sign-out): the card stays, without one-click access.
    for (String id : opRecords.findIdsForUser(f.user().getUserId()))
      opSessions.revoke(id, f.user().getUserId(), "LOGOUT");
    String tx = transaction(f, browser, null);
    cards = cards(browser, tx, device);
    assertFalse(cards.get(0).get("signedIn").asBoolean());
    assertEquals(409, resume(browser, tx, device, cards.get(0).get("id").asText()).getResponse().getStatus());

    // Removing the card is limited to this browser.
    String account = cards.get(0).get("id").asText();
    Cookie stranger = new Cookie(BrowserAccountService.COOKIE, "B".repeat(43));
    mvc.perform(
            post("/auth-server/login/accounts/forget")
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf())
                .cookie(stranger)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"account\":\"" + account + "\"}"))
        .andExpect(status().isNotFound());
    mvc.perform(
            post("/auth-server/login/accounts/forget")
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf())
                .cookie(device)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"account\":\"" + account + "\"}"))
        .andExpect(status().isNoContent());
    assertEquals(0, cards(browser, tx, device).size());
  }

  @Test
  void initialsComeFromTheFirstWordsOfTheName() {
    assertEquals("AL", BrowserAccountService.initials("ana  lópez garcía"));
    assertEquals("J", BrowserAccountService.initials("juan"));
    assertEquals("JP", BrowserAccountService.initials("juan.perez@example.test"));
    assertEquals("?", BrowserAccountService.initials(" "));
  }

  @Test
  void usingTheApplicationKeepsTheSingleSignOnAlive() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    String opId = opFor(family(issued));
    var op = opRecords.findById(opId).orElseThrow();
    Instant old = Instant.now().minusSeconds(1_200);
    op.setLastSeenAt(old);
    opRecords.saveAndFlush(op);
    refresh(f, issued);
    assertTrue(
        opRecords.findById(opId).orElseThrow().getLastSeenAt().isAfter(old.plusSeconds(1_000)),
        "a token refresh counts as activity of the single sign-on");
  }
}
