package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.GroupClaims;
import es.construk.authserver.util.TokenDigests;
import java.net.URI;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Multigrupo (P2.22): a client lets the person pick the group (pool) to work with at sign-in and
 * switch it when renewing the token, never to a group the person does not belong to. Clients in
 * the default mode keep their exact behaviour.
 */
class MultigroupLoginTest extends BrowserSessionTestSupport {
  private static final String SCOPE = "openid offline_access attributes";

  @Autowired UserGroupRepository groupRepo;
  @Autowired AttributeDefRepository defs;
  @Autowired GroupAttributeRepository groupValues;
  @Autowired AuditLogRepository auditLog;

  record Setup(Fixture f, UserGroup a, UserGroup b, UserGroup foreign) {}

  Setup setup(GroupMode mode, int memberships) throws Exception {
    var f = fixture(true);
    var client = f.client();
    var allowed = new ClientScope();
    allowed.setClient(client);
    allowed.setScope("attributes");
    client.getAllowedScopes().add(allowed);
    client.setGroupMode(mode);
    client.setFirstParty(true);
    client.setAccessTokenFormat(es.construk.authserver.data.internal.AccessTokenFormat.JWT);
    client = clients.save(client);
    f = new Fixture(client, f.user(), f.code(), f.verifier());
    var def = new AttributeDef();
    def.setApp(client.getApp());
    def.setKey("pool");
    def.setLabel("Pool");
    def = defs.save(def);
    var a = group("a", def, "pool_a", memberships >= 1 ? f.user() : null);
    var b = group("b", def, "pool_b", memberships >= 2 ? f.user() : null);
    var foreign = group("x", def, "pool_x", null);
    return new Setup(f, a, b, foreign);
  }

  UserGroup group(String prefix, AttributeDef def, String pool, User member) {
    var g = new UserGroup();
    g.setSlug(prefix + UUID.randomUUID().toString().substring(0, 8));
    g.setName("Grupo " + prefix.toUpperCase(Locale.ROOT));
    if (member != null) g.getMembers().add(member.getUserId());
    g = groupRepo.save(g);
    var value = new GroupAttribute();
    value.setGroupId(g.getId());
    value.setDef(def);
    value.setValue(pool);
    groupValues.save(value);
    return g;
  }

  org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder authorize(
      Fixture f, MockHttpSession browser, String scope, String prompt) {
    var request =
        get("/auth-server/authorize")
            .contextPath("/auth-server")
            .session(browser)
            .param("response_type", "code")
            .param("client_id", f.client().getClientId())
            .param("redirect_uri", "https://client.test/cb")
            .param("scope", scope)
            .param("code_challenge_method", "S256")
            .param(
                "code_challenge",
                codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge());
    if (prompt != null) request.param("prompt", prompt);
    return request;
  }

  /** Follows the sign-in until the client callback or the group chooser. */
  String walk(Fixture f, MockHttpSession browser, String scope, String prompt) throws Exception {
    String location =
        mvc.perform(authorize(f, browser, scope, prompt)).andReturn().getResponse().getRedirectedUrl();
    for (int step = 0; step < 8; step++) {
      if (location.startsWith("https://client.test/cb") || location.contains("/group-select"))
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

  static String param(String location, String name) {
    return UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst(name);
  }

  @SuppressWarnings("unchecked")
  static List<String> groupsIn(Map<String, Object> issued) throws Exception {
    var claims =
        com.nimbusds.jwt.SignedJWT.parse((String) issued.get("access_token")).getJWTClaimsSet();
    var entries = (List<Map<String, Object>>) claims.getClaim(GroupClaims.CLAIM);
    if (entries == null) return List.of();
    return entries.stream().map(e -> (String) e.get("slug")).toList();
  }

  Map<String, Object> refresh(Fixture f, Map<String, Object> issued, String scope) {
    return tokenService.exchangeRefreshToken(
        clientAuthorization(f.client(), "client-secret"),
        (String) issued.get("refresh_token"),
        f.client().getClientId(),
        null,
        scope);
  }

  @Test
  void chooseModeAsksForTheGroupAndTheTokenCarriesOnlyThatOne() throws Exception {
    var s = setup(GroupMode.CHOOSE, 2);
    var browser = new MockHttpSession();
    String location = walk(s.f(), browser, SCOPE, null);
    assertTrue(location.contains("/group-select"), location);
    String tx = param(location, "transaction_id");

    // The chooser offers exactly the person's groups, never another one.
    mvc.perform(
            get("/auth-server/group-select/options")
                .contextPath("/auth-server")
                .session(browser)
                .param("transaction_id", tx))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.groups.length()").value(2))
        .andExpect(jsonPath("$.groups[*].slug").value(org.hamcrest.Matchers.containsInAnyOrder(
            s.a().getSlug(), s.b().getSlug())));
    // A group of someone else is refused.
    mvc.perform(
            post("/auth-server/group-select/choose")
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf())
                .param("transaction_id", tx)
                .param("group", s.foreign().getSlug()))
        .andExpect(status().isBadRequest());
    // Without the CSRF token nothing is chosen.
    mvc.perform(
            post("/auth-server/group-select/choose")
                .contextPath("/auth-server")
                .session(browser)
                .param("transaction_id", tx)
                .param("group", s.b().getSlug()))
        .andExpect(status().isForbidden());

    String back =
        mvc.perform(
                post("/auth-server/group-select/choose")
                    .contextPath("/auth-server")
                    .session(browser)
                    .with(csrf())
                    .param("transaction_id", tx)
                    .param("group", s.b().getSlug()))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String callback =
        mvc.perform(get(URI.create(back)).contextPath("/auth-server").session(browser))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(callback.startsWith("https://client.test/cb?code="), callback);
    var issued = redeem(s.f(), param(callback, "code"));
    assertTrue(((String) issued.get("scope")).contains("group:" + s.b().getSlug()));
    assertEquals(List.of(s.b().getSlug()), groupsIn(issued));
    assertEquals(1, auditLog.findAll().stream().filter(l -> "CHOOSE_ACTIVE_GROUP".equals(l.getAction())
        && s.f().user().getUserId().equals(l.getTargetId())).count());

    // Switch without signing in again: renew naming the other group.
    var switched = refresh(s.f(), issued, SCOPE + " group:" + s.a().getSlug());
    assertEquals(List.of(s.a().getSlug()), groupsIn(switched));
    assertTrue(auditLog.findAll().stream().anyMatch(l -> "SWITCH_ACTIVE_GROUP".equals(l.getAction())
        && s.f().user().getUserId().equals(l.getTargetId())));
    // A plain renewal keeps the current group.
    var kept = refresh(s.f(), switched, null);
    assertEquals(List.of(s.a().getSlug()), groupsIn(kept));
    // Never to someone else's group, never two at once, never a scope the grant lacks.
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> refresh(s.f(), kept, SCOPE + " group:" + s.foreign().getSlug())).getCode());
  }

  @Test
  void switchingIsRefusedForTwoGroupsAForeignGroupOrAWiderScope() throws Exception {
    var s = setup(GroupMode.SWITCH, 2);
    String location = walk(s.f(), new MockHttpSession(), SCOPE, null);
    assertTrue(location.startsWith("https://client.test/cb?code="), location);
    var issued = redeem(s.f(), param(location, "code"));
    // SWITCH without a choice works with every group, as before.
    assertEquals(
        Set.of(s.a().getSlug(), s.b().getSlug()), new HashSet<>(groupsIn(issued)));
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> refresh(s.f(), issued, SCOPE + " group:" + s.a().getSlug() + " group:" + s.b().getSlug())).getCode());
    var fresh = refresh(s.f(), issued, null);
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> refresh(s.f(), fresh, SCOPE + " profile group:" + s.a().getSlug())).getCode());
  }

  @Test
  void tokenExchangeKeepsTheActiveGroupOfAMultigroupClientAndNeverWidensIt() throws Exception {
    // P2.24 (7): the selector is not in the client's scope list, yet the exchanged token keeps it.
    var s = setup(GroupMode.SWITCH, 2);
    var grant = new es.construk.authserver.jpa.entity.client.ClientGrantType();
    grant.setClient(s.f().client());
    grant.setGrantType(es.construk.authserver.service.TokenService.TOKEN_EXCHANGE_GRANT);
    s.f().client().getAllowedGrantTypes().add(grant);
    var client = clients.saveAndFlush(s.f().client());
    var api = new Audience();
    api.setApp(client.getApp());
    api.setAud("https://api-" + client.getClientId() + ".test");
    api = audiences.save(api);
    var binding = new ClientAudience();
    binding.setId(new ClientAudienceId(client.getClientId(), api.getId()));
    binding.setClient(client);
    binding.setAudience(api);
    clientAudiences.saveAndFlush(binding);
    String location = walk(s.f(), new MockHttpSession(), SCOPE, null);
    var issued = redeem(s.f(), param(location, "code"));
    var active = refresh(s.f(), issued, SCOPE + " group:" + s.a().getSlug());
    String target = api.getAud();
    java.util.function.Function<String, Map<String, Object>> swap =
        scope ->
            tokenService.exchangeToken(
                clientAuthorization(client, "client-secret"), client.getClientId(), null, null,
                null, (String) active.get("access_token"), es.construk.authserver.service.TokenService.ACCESS_TOKEN_TYPE,
                null, scope, target, null);

    var kept = swap.apply(null);
    assertEquals("attributes group:" + s.a().getSlug(), kept.get("scope"));
    assertEquals(List.of(s.a().getSlug()), groupsIn(kept));
    // Dropping the selector would widen the token to every group; naming another one, switch it.
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class, () -> swap.apply("attributes")).getCode());
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> swap.apply("attributes group:" + s.b().getSlug())).getCode());
  }

  @Test
  void switchModeDeniesAGroupThePersonDoesNotBelongTo() throws Exception {
    var s = setup(GroupMode.SWITCH, 2);
    String location =
        walk(s.f(), new MockHttpSession(), SCOPE + " group:" + s.foreign().getSlug(), null);
    assertEquals("access_denied", param(location, "error"), location);
    // A member group named at sign-in is used directly.
    var s2 = setup(GroupMode.SWITCH, 2);
    String ok = walk(s2.f(), new MockHttpSession(), SCOPE + " group:" + s2.a().getSlug(), null);
    assertTrue(ok.startsWith("https://client.test/cb?code="), ok);
    assertEquals(List.of(s2.a().getSlug()), groupsIn(redeem(s2.f(), param(ok, "code"))));
  }

  @Test
  void chooseModeWithASingleGroupSkipsTheChooserAndPromptNoneNeverShowsIt() throws Exception {
    var single = setup(GroupMode.CHOOSE, 1);
    String location = walk(single.f(), new MockHttpSession(), SCOPE, null);
    assertTrue(location.startsWith("https://client.test/cb?code="), location);
    assertEquals(List.of(single.a().getSlug()), groupsIn(redeem(single.f(), param(location, "code"))));

    var several = setup(GroupMode.CHOOSE, 2);
    var browser = new MockHttpSession();
    assertTrue(walk(several.f(), browser, SCOPE, null).contains("/group-select"));
    String silent = walk(several.f(), browser, SCOPE, "none");
    assertEquals("interaction_required", param(silent, "error"), silent);
  }

  @Test
  void theDefaultModeKeepsTheExactScopeListAndTheOldRules() throws Exception {
    var s = setup(GroupMode.ALL, 2);
    // group:<slug> not in the client's list: refused at sign-in, as before P2.22.
    String location =
        mvc.perform(authorize(s.f(), new MockHttpSession(), SCOPE + " group:" + s.a().getSlug(), null))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertEquals("invalid_scope", param(location, "error"), location);
    String ok = walk(s.f(), new MockHttpSession(), SCOPE, null);
    var issued = redeem(s.f(), param(ok, "code"));
    assertEquals(Set.of(s.a().getSlug(), s.b().getSlug()), new HashSet<>(groupsIn(issued)));
    // ...and no switching when renewing.
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> refresh(s.f(), issued, SCOPE + " group:" + s.a().getSlug())).getCode());
  }

  @Test
  void onlyAnAppAdministratorSetsTheModeAndNeverOnAGlobalClient() throws Exception {
    var s = setup(GroupMode.ALL, 0);
    var client = clients.findById(s.f().client().getClientId()).orElseThrow();
    org.springframework.security.core.context.SecurityContextHolder.getContext()
        .setAuthentication(
            new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                "nobody", null, List.of()));
    try {
      assertThrows(
          org.springframework.web.server.ResponseStatusException.class,
          () -> adminApps.setGroupMode(client.getClientId(), GroupMode.CHOOSE));
    } finally {
      org.springframework.security.core.context.SecurityContextHolder.clearContext();
    }
    assertEquals(GroupMode.ALL, clients.findById(client.getClientId()).orElseThrow().getGroupMode());
  }

  @Test
  void theChooserRefusesBadInputAndCanBeCancelled() throws Exception {
    // Without a sign-in in progress there is nothing to offer.
    mvc.perform(get("/auth-server/group-select").contextPath("/auth-server"))
        .andExpect(status().is3xxRedirection());
    mvc.perform(get("/auth-server/group-select/options").contextPath("/auth-server"))
        .andExpect(status().is3xxRedirection());
    mvc.perform(
            post("/auth-server/group-select/choose")
                .contextPath("/auth-server")
                .with(csrf())
                .param("group", "abc"))
        .andExpect(status().is3xxRedirection());
    mvc.perform(
            post("/auth-server/group-select/choose")
                .contextPath("/auth-server")
                .session(new MockHttpSession())
                .with(csrf())
                .param("group", "abc"))
        .andExpect(status().is3xxRedirection());

    var s = setup(GroupMode.CHOOSE, 2);
    var browser = new MockHttpSession();
    // Naming a group the person lacks, in CHOOSE, shows the chooser instead of failing.
    String location = walk(s.f(), browser, SCOPE + " group:" + s.foreign().getSlug(), null);
    assertTrue(location.contains("/group-select"), location);
    String tx = param(location, "transaction_id");
    mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
        .andExpect(status().isOk());
    for (String bad : new String[] {null, "Mal Formado"}) {
      var request =
          post("/auth-server/group-select/choose")
              .contextPath("/auth-server")
              .session(browser)
              .with(csrf())
              .param("transaction_id", tx);
      if (bad != null) request.param("group", bad);
      mvc.perform(request).andExpect(status().isBadRequest());
    }
    String cancelled =
        mvc.perform(
                post("/auth-server/group-select/choose")
                    .contextPath("/auth-server")
                    .session(browser)
                    .with(csrf())
                    .param("transaction_id", tx)
                    .param("decision", "cancel"))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertEquals("access_denied", param(cancelled, "error"), cancelled);
  }

  @Test
  void chooseModeWithoutGroupsSignsInWithAllAndRenewalsFollowMembership() throws Exception {
    var none = setup(GroupMode.CHOOSE, 0);
    String location = walk(none.f(), new MockHttpSession(), SCOPE, null);
    assertTrue(location.startsWith("https://client.test/cb?code="), location);
    assertEquals(List.of(), groupsIn(redeem(none.f(), param(location, "code"))));

    var s = setup(GroupMode.SWITCH, 2);
    String ok = walk(s.f(), new MockHttpSession(), SCOPE + " group:" + s.a().getSlug(), null);
    var issued = redeem(s.f(), param(ok, "code"));
    // A malformed selector is refused; a renewal without a selector works with every group again.
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> refresh(s.f(), issued, SCOPE + " group:Mal")).getCode());
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> refresh(s.f(), issued, "openid \"x\"")).getCode());
    var all = refresh(s.f(), issued, SCOPE);
    assertEquals(Set.of(s.a().getSlug(), s.b().getSlug()), new HashSet<>(groupsIn(all)));
    var back = refresh(s.f(), all, "openid attributes group:" + s.b().getSlug());
    assertEquals(List.of(s.b().getSlug()), groupsIn(back));
    // Removed from the active group: the next renewal fails instead of silently widening.
    jdbc.update(
        "delete from oidc_group_member where group_id = ? and user_id = ?",
        s.b().getId(),
        s.f().user().getUserId());
    assertEquals("invalid_scope", assertThrows(OAuthJsonException.class,
        () -> refresh(s.f(), back, null)).getCode());
  }

  @Test
  void aSuperadminSetsTheModeOnAnAppClientButNotOnAGlobalOne() throws Exception {
    var s = setup(GroupMode.ALL, 0);
    var principal =
        new es.construk.authserver.config.SecurityUser(
            s.f().user(),
            List.of(
                new org.springframework.security.core.authority.SimpleGrantedAuthority(
                    "ROLE_GLOBAL_superadmin")));
    org.springframework.security.core.context.SecurityContextHolder.getContext()
        .setAuthentication(
            new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                principal, null, principal.getAuthorities()));
    try {
      String id = s.f().client().getClientId();
      assertEquals(GroupMode.ALL, adminApps.getGroupMode(id));
      assertEquals(GroupMode.SWITCH, adminApps.setGroupMode(id, GroupMode.SWITCH));
      assertEquals(GroupMode.SWITCH, adminApps.setGroupMode(id, GroupMode.SWITCH));
      assertEquals(GroupMode.SWITCH, adminApps.getGroupMode(id));
      assertEquals(GroupMode.ALL, adminApps.setGroupMode(id, GroupMode.ALL));
      assertThrows(
          org.springframework.web.server.ResponseStatusException.class,
          () -> adminApps.getGroupMode("no-such-client"));
      assertThrows(
          org.springframework.web.server.ResponseStatusException.class,
          () -> adminApps.setGroupMode("no-such-client", GroupMode.ALL));
      var globalApp =
          apps.findByCode("GLOBAL")
              .orElseGet(
                  () -> {
                    var app = new App();
                    app.setCode("GLOBAL");
                    app.setName("Global");
                    return apps.save(app);
                  });
      var globalClient = new Client("glob-" + UUID.randomUUID().toString().substring(0, 8));
      globalClient.setApp(globalApp);
      clients.save(globalClient);
      {
        String gid = globalClient.getClientId();
        assertEquals(
            422,
            assertThrows(
                    org.springframework.web.server.ResponseStatusException.class,
                    () -> adminApps.setGroupMode(gid, GroupMode.CHOOSE))
                .getStatusCode()
                .value());
      }
    } finally {
      org.springframework.security.core.context.SecurityContextHolder.clearContext();
    }
  }

  @Autowired es.construk.authserver.service.ConsentService consents2;

  @Test
  void consentIgnoresSelectorsOnlyForMultigroupClientsAndToleratesOddInput() throws Exception {
    var s = setup(GroupMode.SWITCH, 1);
    String user = s.f().user().getUserId();
    String id = s.f().client().getClientId();
    consents2.currentReceipt(user, null, "openid");
    consents2.currentReceipt(user, id, null);
    consents2.currentReceipt(user, "no-such-client", "openid");
    consents2.currentReceipt(user, id, "openid \"x\"");
    // Selectors are not part of the consent of a multigroup client.
    assertEquals(
        consents2.currentReceipt(user, id, "openid"),
        consents2.currentReceipt(user, id, "openid group:" + s.a().getSlug()));
  }
}
