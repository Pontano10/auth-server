package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.entity.UserPhoto;
import es.construk.authserver.jpa.entity.UserProfile;
import es.construk.authserver.jpa.repository.BrowserAccountRepository;
import es.construk.authserver.jpa.repository.UserPhotoRepository;
import es.construk.authserver.jpa.repository.UserProfileRepository;
import es.construk.authserver.service.BrowserAccountService;
import es.construk.authserver.service.OpSessionManager;
import jakarta.servlet.http.Cookie;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.http.MediaType;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Edge cases of the browser's account cards: which browser a card belongs to and how many it keeps. */
class BrowserAccountGuardsTest extends SecurityFlowTestSupport {
  @Autowired BrowserAccountService cards;
  @Autowired BrowserAccountRepository accounts;
  @Autowired UserProfileRepository profiles;
  @Autowired UserPhotoRepository photos;
  @Autowired OpSessionManager opSessions;

  @BeforeEach
  void clean() {
    accounts.deleteAll();
  }

  private static MockHttpServletRequest browser(Cookie... cookies) {
    var request = new MockHttpServletRequest();
    if (cookies.length > 0) request.setCookies(cookies);
    return request;
  }

  /** Signs a new person in on a browser and returns the browser's device cookie. */
  private Cookie remember(Cookie device, String userId, String opSession) {
    var response = new MockHttpServletResponse();
    cards.remember(device == null ? browser() : browser(device), response, userId, opSession);
    var header = response.getHeader("Set-Cookie");
    if (header == null) return device;
    String value = header.substring(header.indexOf('=') + 1, header.indexOf(';'));
    return new Cookie(BrowserAccountService.COOKIE, value);
  }

  @Test
  void aBrowserWithoutAValidSingleCookieHasNoCards() throws Exception {
    String user = fixture(false).user().getUserId();
    Cookie device = remember(null, user, "op-1");
    String id = accounts.findAll().getFirst().getId();
    assertEquals(1, cards.list(browser(device), null).size());
    // No cookies, another cookie, a malformed value or the cookie twice: nothing is shown.
    for (var request :
        List.of(
            browser(),
            browser(new Cookie("other", "x")),
            browser(new Cookie(BrowserAccountService.COOKIE, "short")),
            browser(device, new Cookie(BrowserAccountService.COOKIE, device.getValue())))) {
      assertTrue(cards.list(request, null).isEmpty());
      assertTrue(cards.resume(request, id, null).isEmpty());
      assertTrue(cards.photo(request, id).isEmpty());
      assertFalse(cards.forget(request, id));
    }
    assertTrue(cards.resume(browser(device), null, null).isEmpty());
    assertTrue(cards.photo(browser(device), null).isEmpty());
    assertFalse(cards.forget(browser(device), null));
    assertFalse(cards.forget(browser(device), "unknown"));
    // The session behind the card is not live, so it asks for the password.
    assertTrue(cards.resume(browser(device), id, null).isEmpty());
    assertFalse(cards.list(browser(device), null).getFirst().signedIn());
  }

  @Test
  void incompleteSignInsAndUnknownPeopleLeaveNoCard() throws Exception {
    String user = fixture(false).user().getUserId();
    var response = new MockHttpServletResponse();
    cards.remember(browser(), response, null, "op");
    cards.remember(browser(), response, user, null);
    cards.remember(browser(), null, user, "op");
    cards.remember(browser(), response, "no-such-user", "op");
    assertEquals(0, accounts.count());
    assertNull(response.getHeader("Set-Cookie"));
  }

  @Test
  void signingInAgainUpdatesTheSameCardAndKeepsAtMostFive() throws Exception {
    String first = fixture(false).user().getUserId();
    Cookie device = remember(null, first, "op-1");
    // The same session again within a minute: nothing to write.
    var quiet = new MockHttpServletResponse();
    cards.remember(browser(device), quiet, first, "op-1");
    assertNull(quiet.getHeader("Set-Cookie"));
    // A new session for the same person reuses the card.
    remember(device, first, "op-2");
    assertEquals(1, accounts.count());
    assertEquals("op-2", accounts.findAll().getFirst().getOpSessionId());
    List<String> others = new ArrayList<>();
    for (int i = 0; i < 5; i++) {
      String other = fixture(false).user().getUserId();
      others.add(other);
      remember(device, other, "op-other-" + i);
    }
    assertEquals(5, accounts.count(), "the oldest card goes when a sixth person signs in");
    assertTrue(accounts.findAll().stream().noneMatch(a -> a.getUser().getUserId().equals(first)));
  }

  @Test
  void aCardShowsTheChosenNameItsInitialsAndWhetherThereIsAPhoto() throws Exception {
    var f = fixture(false);
    String user = f.user().getUserId();
    Cookie device = remember(null, user, "op-1");
    var card = cards.list(browser(device), null).getFirst();
    assertEquals(f.user().getUsername(), card.name());
    assertFalse(card.photo());
    var profile = new UserProfile(user);
    profile.setDisplayName("  ");
    profiles.save(profile);
    assertEquals(f.user().getUsername(), cards.list(browser(device), null).getFirst().name());
    profile.setDisplayName("Ana López");
    profiles.save(profile);
    var photo = new UserPhoto();
    photo.setUserId(user);
    photo.setContentType("image/png");
    photo.setData(new byte[] {1, 2, 3});
    photos.save(photo);
    card = cards.list(browser(device), null).getFirst();
    assertEquals("Ana López", card.name());
    assertEquals("AL", card.initials());
    assertTrue(card.photo());
    assertArrayEquals(new byte[] {1, 2, 3}, cards.photo(browser(device), card.id()).orElseThrow().data());
    // A disabled account disappears from the chooser and its picture is no longer served.
    var disabled = users.findById(user).orElseThrow();
    disabled.setEnabled(false);
    users.save(disabled);
    assertTrue(cards.list(browser(device), null).isEmpty());
    assertTrue(cards.photo(browser(device), card.id()).isEmpty());
    assertTrue(cards.resume(browser(device), card.id(), null).isEmpty());
    assertTrue(cards.forget(browser(device), card.id()));
  }

  @Test
  void initialsSkipSeparatorsAndEmptyNames() {
    assertEquals("?", BrowserAccountService.initials(null));
    assertEquals("?", BrowserAccountService.initials("..."));
    assertEquals("AB", BrowserAccountService.initials("-ana -berta -carla"));
  }

  @Test
  void outsideASignInTheChooserShowsNothingAndCannotContinue() throws Exception {
    mvc.perform(get("/auth-server/login/accounts").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.resumable").value(false))
        .andExpect(jsonPath("$.accounts").isEmpty());
    mvc.perform(
            get("/auth-server/login/accounts/photo")
                .contextPath("/auth-server")
                .param("account", "x".repeat(37)))
        .andExpect(status().isNotFound());
    mvc.perform(
            get("/auth-server/login/accounts/photo")
                .contextPath("/auth-server")
                .param("account", "unknown"))
        .andExpect(status().isNotFound());
    mvc.perform(
            post("/auth-server/login/accounts/continue")
                .contextPath("/auth-server")
                .with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"account\":\"unknown\"}"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void anUnknownOrMissingSessionIsNeverLive() throws Exception {
    String user = fixture(false).user().getUserId();
    assertTrue(opSessions.live(null, user).isEmpty());
    assertTrue(opSessions.live("missing", user).isEmpty());
    assertDoesNotThrow(() -> opSessions.touch(null, java.time.Instant.now()));
  }
}
