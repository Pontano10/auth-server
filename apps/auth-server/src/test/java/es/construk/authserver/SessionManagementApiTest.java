package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

class SessionManagementApiTest extends BrowserSessionTestSupport {
  RequestPostProcessor actor(Fixture fixture, String userId, String role, String access) {
    List<org.springframework.security.core.GrantedAuthority> authorities =
        List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_" + role));
    return authentication(
        new BearerTokenAuthentication(
            new DefaultOAuth2AuthenticatedPrincipal(
                userId,
                Map.of(
                    "sub", userId,
                    "aud", "GLOBAL_ADMIN",
                    "client_id", fixture.client().getClientId()),
                authorities),
            new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                access,
                Instant.now(),
                Instant.now().plusSeconds(300)),
            authorities));
  }

  String path(Fixture f) {
    return "/admin/user/" + f.user().getUserId();
  }

  Fixture format(AccessTokenFormat format) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    return f;
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void pagesKeepStableFamiliesAndExposeRenewableExpiredAccess(AccessTokenFormat format)
      throws Exception {
    var f = format(format);
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    var second = redeem(f, webCode(f, browser, false));
    var rotated = refresh(f, first);
    String raw = (String) rotated.get("access_token");
    String family = family(rotated);
    var token = tokens.findByAccessToken(TokenDigests.digest(raw)).orElseThrow();
    token.setExpiresAt(Instant.now().minusSeconds(1));
    tokens.save(token);
    // Equal timestamps exercise the deterministic ID tie-breaker across pages.
    jdbc.update(
        "update oidc_token_family set created_at=? where id in (?,?)",
        java.sql.Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")),
        family,
        family(second));
    var current = sessions.currentSession(raw);
    var one = sessions.sessions(f.user().getUserId(), 0, 1, current);
    var two = sessions.sessions(f.user().getUserId(), 1, 1, current);
    assertEquals(2, one.total());
    assertEquals(2, two.total());
    assertNotEquals(one.items().getFirst().id(), two.items().getFirst().id());
    assertTrue(one.items().getFirst().id().compareTo(two.items().getFirst().id()) < 0);
    var response =
        sessions.sessions(f.user().getUserId(), 0, 100, current).items().stream()
            .filter(s -> s.id().equals(family))
            .findFirst()
            .orElseThrow();
    assertEquals("REFRESH_ONLY", response.state());
    assertTrue(response.renewable());
    assertTrue(response.current());
    assertEquals(opFor(family), response.opSessionId());
    assertEquals(format.name(), response.accessTokenFormat());
    assertNotNull(response.lastUsedAt());
    assertEquals(token.getRefreshExpiresAt(), response.expiresAt());
    mvc.perform(
            get(path(f) + "/sessions")
                .param("size", "1")
                .with(actor(f, f.user().getUserId(), "user", raw)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.total").value(2))
        .andExpect(jsonPath("$.items.length()").value(1))
        .andExpect(jsonPath("$.size").value(1));
    assertEquals(1, sessions.devices(f.user().getUserId(), 0, 10, current).items().size());
    assertTrue(sessions.devices(f.user().getUserId(), 0, 10, current).items().getFirst().current());
    assertTrue(sessions.sessions(f.user().getUserId(), 100, 10, current).items().isEmpty());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void deviceApiClosesAllBoundGrantsButPreservesOtherBrowsersAndAudits(AccessTokenFormat format)
      throws Exception {
    var f = format(format);
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    var sibling = redeem(f, webCode(f, browser, false));
    var other = redeem(f, webCode(f, new MockHttpSession(), false));
    String op = opFor(family(first));
    String access = (String) other.get("access_token");
    mvc.perform(
            post(path(f) + "/op-sessions/" + op + "/revoke")
                .with(actor(f, f.user().getUserId(), "user", access)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.currentSessionRevoked").value(false));
    for (var revoked : List.of(first, sibling)) {
      assertFalse(
          tokenIntrospection.introspect((String) revoked.get("access_token"), null).active());
      assertThrows(OAuthJsonException.class, () -> refresh(f, revoked));
    }
    assertNotNull(refresh(f, other).get("refresh_token"));
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from audit_log where action='REVOKE_OP_SESSION' and target_id=? and"
                + " actor=?",
            Integer.class,
            op,
            f.user().getUserId()));
    mvc.perform(
            get(path(f) + "/op-sessions")
                .param("size", "1")
                .with(actor(f, f.user().getUserId(), "user", access)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.total").value(2))
        .andExpect(jsonPath("$.items.length()").value(1));
    mvc.perform(
            post(path(f) + "/op-sessions/" + op + "/revoke")
                .with(actor(f, f.user().getUserId(), "user", access)))
        .andExpect(status().isOk());
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void currentDeviceAndGlobalClosureReturnLocalInvalidationSignal(AccessTokenFormat format)
      throws Exception {
    var f = format(format);
    var first = redeem(f, webCode(f, new MockHttpSession(), false));
    String access = (String) first.get("access_token");
    mvc.perform(
            post(path(f) + "/op-sessions/" + opFor(family(first)) + "/revoke")
                .with(actor(f, f.user().getUserId(), "user", access)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.currentSessionRevoked").value(true));
    var fresh = redeem(f, webCode(f, new MockHttpSession(), false));
    var legacyUnbound = exchange(f);
    var outsider = fixture(false);
    var untouched = exchange(outsider);
    access = (String) fresh.get("access_token");
    mvc.perform(
            post(path(f) + "/sessions/revoke-all")
                .with(actor(f, f.user().getUserId(), "user", access)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.currentSessionRevoked").value(true));
    for (var revoked : List.of(fresh, legacyUnbound))
      assertThrows(OAuthJsonException.class, () -> refresh(f, revoked));
    assertNotNull(refresh(outsider, untouched).get("refresh_token"));
    assertTrue(sessions.sessions(f.user().getUserId(), 0, 100, null).items().isEmpty());
    assertTrue(
        sessions.devices(f.user().getUserId(), 0, 100, null).items().stream()
            .allMatch(s -> s.state().equals("REVOKED")));
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from audit_log where action='REVOKE_ALL_SESSIONS' and target_id=? and"
                + " actor=?",
            Integer.class,
            f.user().getUserId(),
            f.user().getUserId()));
  }

  @Test
  void ownersAndSuperadminsHaveExplicitBoundariesForEveryNewRoute() throws Exception {
    var f = fixture(false);
    var issued = redeem(f, webCode(f, new MockHttpSession(), false));
    var stranger = fixture(false);
    String raw = (String) issued.get("access_token");
    String op = opFor(family(issued));
    for (String suffix : List.of("/sessions", "/op-sessions")) {
      mvc.perform(get(path(f) + suffix).with(actor(f, stranger.user().getUserId(), "admin", raw)))
          .andExpect(status().isForbidden());
      mvc.perform(
          get(path(f) + suffix)
              .with(actor(f, stranger.user().getUserId(), "superadmin", raw)))
          .andExpect(status().isOk());
    }
    for (String suffix : List.of("/sessions/revoke-all", "/op-sessions/" + op + "/revoke")) {
      mvc.perform(
          post(path(f) + suffix).with(actor(f, stranger.user().getUserId(), "admin", raw)))
          .andExpect(status().isForbidden());
    }
    mvc.perform(
            post(path(stranger) + "/op-sessions/" + op + "/revoke")
                .with(actor(f, stranger.user().getUserId(), "user", raw)))
        .andExpect(status().isNotFound());
    mvc.perform(
            post(path(f) + "/op-sessions/missing/revoke")
                .with(actor(f, f.user().getUserId(), "user", raw)))
        .andExpect(status().isNotFound());
    mvc.perform(
            post(path(f) + "/sessions/revoke-all")
                .with(actor(f, stranger.user().getUserId(), "superadmin", "unknown-token")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.currentSessionRevoked").value(false));
  }

  @Test
  void theOwnerNamesABrowserSessionAndNobodyElseCan() throws Exception {
    var f = fixture(false);
    var issued = redeem(f, webCode(f, new MockHttpSession(), false));
    var stranger = fixture(false);
    String raw = (String) issued.get("access_token");
    String op = opFor(family(issued));
    String url = path(f) + "/op-sessions/" + op + "/description";
    mvc.perform(
            put(url)
                .with(actor(f, f.user().getUserId(), "user", raw))
                .contentType("application/json")
                .content("{\"description\":\"  Portátil de casa  \"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.description").value("Portátil de casa"));
    assertEquals(
        "Portátil de casa",
        sessions.devices(f.user().getUserId(), 0, 10, null).items().getFirst().description());
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from audit_log where action='DESCRIBE_OP_SESSION' and target_id=?",
            Integer.class,
            op));
    // Too long, or with control characters: rejected.
    for (String bad : List.of("x".repeat(81), "a\\u0007b"))
      mvc.perform(
              put(url)
                  .with(actor(f, f.user().getUserId(), "user", raw))
                  .contentType("application/json")
                  .content("{\"description\":\"" + bad + "\"}"))
          .andExpect(status().isBadRequest());
    // Another user (even naming the session under their own account) cannot.
    mvc.perform(
            put(url)
                .with(actor(f, stranger.user().getUserId(), "admin", raw))
                .contentType("application/json")
                .content("{\"description\":\"x\"}"))
        .andExpect(status().isForbidden());
    mvc.perform(
            put(path(stranger) + "/op-sessions/" + op + "/description")
                .with(actor(f, stranger.user().getUserId(), "user", raw))
                .contentType("application/json")
                .content("{\"description\":\"x\"}"))
        .andExpect(status().isNotFound());
    // Blank removes the name.
    mvc.perform(
            put(url)
                .with(actor(f, f.user().getUserId(), "user", raw))
                .contentType("application/json")
                .content("{\"description\":\" \"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.description").value(org.hamcrest.Matchers.nullValue()));
  }

  @Test
  void paginationRejectsInvalidInputWithoutLeakingRecords() throws Exception {
    var f = fixture(false);
    for (String endpoint : List.of("/sessions", "/op-sessions")) {
      for (String[] params :
          List.of(
              new String[] {"page", "-1"},
              new String[] {"page", "1000001"},
              new String[] {"size", "0"},
              new String[] {"size", "101"},
              new String[] {"page", "abc"})) {
        mvc.perform(
                get(path(f) + endpoint)
                    .param(params[0], params[1])
                    .with(actor(f, f.user().getUserId(), "user", "unknown-token")))
            .andExpect(status().isBadRequest());
      }
    }
    assertNull(sessions.currentSession("short"));
    assertNull(sessions.currentSession("x".repeat(43)));
  }

  @Test
  void closedBrowserRemainsVisibleWhileItsOfflineGrantIsRevocable() throws Exception {
    var f = fixture(false);
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    var context = sessions.currentSession((String) issued.get("access_token"));
    opSessions.close(browser);
    var listed = sessions.devices(f.user().getUserId(), 0, 20, context).items().getFirst();
    assertEquals("REVOKED", listed.state());
    assertEquals("LOGOUT", listed.revocationReason());
    assertFalse(sessions.sessions(f.user().getUserId(), 0, 20, context).items().isEmpty());
    mvc.perform(
            post(path(f) + "/sessions/" + family(issued) + "/revoke")
                .with(
                    actor(
                        f,
                        f.user().getUserId(),
                        "user",
                        (String) issued.get("access_token"))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.currentSessionRevoked").value(true));
    assertThrows(OAuthJsonException.class, () -> refresh(f, issued));
  }

  @Test
  void devicesExposeIdleAbsoluteAndIdentityInvalidationStates() throws Exception {
    var f = fixture(false);
    var issued = redeem(f, webCode(f, new MockHttpSession(), false));
    String op = opFor(family(issued));
    assertEquals(
        "ACTIVE", sessions.devices(f.user().getUserId(), 0, 20, null).items().getFirst().state());
    var stored = opRecords.findById(op).orElseThrow();
    stored.setExpiresAt(Instant.EPOCH);
    opRecords.save(stored);
    assertEquals(
        "EXPIRED", sessions.devices(f.user().getUserId(), 0, 20, null).items().getFirst().state());
    stored = opRecords.findById(op).orElseThrow();
    stored.setExpiresAt(Instant.now().plusSeconds(300));
    stored.setAbsoluteExpiresAt(Instant.EPOCH);
    opRecords.save(stored);
    var expired = sessions.devices(f.user().getUserId(), 0, 20, null).items().getFirst();
    assertEquals("EXPIRED", expired.state());
    assertEquals(Instant.EPOCH, expired.expiresAt());
    jdbc.update("update oidc_op_session set security_epoch=security_epoch+1 where id=?", op);
    assertEquals(
        "INVALIDATED",
        sessions.devices(f.user().getUserId(), 0, 20, null).items().getFirst().state());
    jdbc.update("update oidc_user set enabled=false where user_id=?", f.user().getUserId());
    assertEquals(
        "INVALIDATED",
        sessions.devices(f.user().getUserId(), 0, 20, null).items().getFirst().state());
    var unbound = fixture(false);
    var unboundIssued = exchange(unbound);
    assertNull(sessions.currentSession((String) unboundIssued.get("access_token")).opSessionId());
    var someoneElse = sessions.currentSession((String) issued.get("access_token"));
    assertFalse(
        sessions
            .sessions(unbound.user().getUserId(), 0, 20, someoneElse)
            .items()
            .getFirst()
            .current());
  }
}
