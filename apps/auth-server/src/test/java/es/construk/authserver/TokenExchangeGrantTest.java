package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.AuthCode;
import es.construk.authserver.jpa.entity.Audience;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ClientAudience;
import es.construk.authserver.jpa.entity.ClientAudienceId;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.service.TokenService;
import es.construk.authserver.util.TokenDigests;
import java.util.Map;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

class TokenExchangeGrantTest extends SecurityFlowTestSupport {
  static final String TYPE = TokenService.ACCESS_TOKEN_TYPE;

  private Client allowExchange(Client client) {
    ClientGrantType g = new ClientGrantType();
    g.setClient(client);
    g.setGrantType(TokenService.TOKEN_EXCHANGE_GRANT);
    client.getAllowedGrantTypes().add(g);
    return clients.saveAndFlush(client);
  }

  private String bindAudience(Client client, String aud) {
    Audience extra = new Audience();
    extra.setApp(client.getApp());
    extra.setAud(aud);
    extra = audiences.save(extra);
    ClientAudience binding = new ClientAudience();
    binding.setId(new ClientAudienceId(client.getClientId(), extra.getId()));
    binding.setClient(client);
    binding.setAudience(extra);
    clientAudiences.saveAndFlush(binding);
    return aud;
  }

  private Map<String, Object> swap(
      Client client, String subject, String type, String scope, String resource, String audience) {
    return tokenService.exchangeToken(
        clientAuthorization(client, "client-secret"),
        client.getClientId(),
        null,
        null,
        null,
        subject,
        type,
        null,
        scope,
        resource,
        audience);
  }

  private void addGroupSelectors(Fixture f, String... selectors) {
    for (String selector : selectors) {
      ClientScope scope = new ClientScope();
      scope.setClient(f.client());
      scope.setScope(selector);
      f.client().getAllowedScopes().add(scope);
    }
    clients.saveAndFlush(f.client());
    AuthCode code = codes.findById(TokenDigests.digest(f.code())).orElseThrow();
    code.setScopes("openid profile email offline_access " + String.join(" ", selectors));
    codes.saveAndFlush(code);
  }

  private static String error(Supplier<?> call) {
    return assertThrows(OAuthJsonException.class, call::get).getCode();
  }

  @Test
  void aClientTradesItsTokenForANarrowerOneAimedAtAnotherOfItsAudiencesInTheSameGrant()
      throws Exception {
    var f = fixture(true);
    Client client = allowExchange(f.client());
    String target = bindAudience(client, "https://api-" + client.getClientId() + ".test");
    String subject = (String) exchange(f).get("access_token");

    var body = swap(client, subject, TYPE, "profile", target, null);
    String issued = (String) body.get("access_token");
    assertNotEquals(subject, issued);
    assertEquals(TYPE, body.get("issued_token_type"));
    assertEquals("Bearer", body.get("token_type"));
    assertEquals("profile", body.get("scope"));
    assertNull(body.get("refresh_token"));
    assertNull(body.get("id_token"));
    var original =
        tokens.findByAccessToken(es.construk.authserver.util.TokenDigests.digest(subject)).orElseThrow();
    var stored =
        tokens.findByAccessToken(es.construk.authserver.util.TokenDigests.digest(issued)).orElseThrow();
    assertEquals(original.getFamilyId(), stored.getFamilyId());
    assertEquals(target, stored.getAudience());
    assertNull(stored.getRefreshToken());
    assertTrue(!stored.getExpiresAt().isAfter(original.getExpiresAt()));

    var introspected = tokenIntrospection.introspect(issued, "access_token");
    assertTrue(introspected.active());
    assertEquals(target, introspected.audience());

    // The audience parameter alone works, and the default scope is every allowed one.
    var viaAudience = swap(client, subject, TYPE, null, null, target);
    assertEquals("profile email", viaAudience.get("scope"));

    // Ending the grant ends what was traded from it.
    jdbc.update("update oidc_token set revoked = true where family_id = ?", original.getFamilyId());
    assertFalse(tokenIntrospection.introspect(issued, "access_token").active());
    assertEquals("invalid_grant", error(() -> swap(client, subject, TYPE, null, target, null)));
  }

  @Test
  void refreshCannotDropGrantedGroupSelectorsAndCanStillNarrowThem() throws Exception {
    var f = fixture(true);
    addGroupSelectors(f, "group:team-a", "group:team-b");
    var issued = exchange(f);
    String refresh = (String) issued.get("refresh_token");

    assertEquals(
        "invalid_scope",
        error(
            () ->
                tokenService.exchangeRefreshToken(
                    clientAuthorization(f.client(), "client-secret"),
                    refresh,
                    f.client().getClientId(),
                    null,
                    "openid profile email offline_access")));

    var reduced =
        tokenService.exchangeRefreshToken(
            clientAuthorization(f.client(), "client-secret"),
            refresh,
            f.client().getClientId(),
            null,
            "openid profile group:team-a");
    assertEquals("openid profile group:team-a", reduced.get("scope"));

    var restored =
        tokenService.exchangeRefreshToken(
            clientAuthorization(f.client(), "client-secret"),
            (String) reduced.get("refresh_token"),
            f.client().getClientId(),
            null);
    assertEquals(
        "openid profile email offline_access group:team-a group:team-b", restored.get("scope"));
  }

  @Test
  void tokenExchangeCannotDropOrLoseSubjectGroupSelectors() throws Exception {
    var f = fixture(true);
    addGroupSelectors(f, "group:team-a", "group:team-b");
    Client client = allowExchange(f.client());
    String target = bindAudience(client, "https://api-" + client.getClientId() + ".test");
    String subject = (String) exchange(f).get("access_token");

    assertEquals(
        "invalid_scope", error(() -> swap(client, subject, TYPE, "profile", target, null)));

    var narrowed = swap(client, subject, TYPE, "profile group:team-a", target, null);
    assertEquals("profile group:team-a", narrowed.get("scope"));

    client.getAllowedScopes().removeIf(s -> s.getScope().startsWith("group:"));
    clients.saveAndFlush(client);
    assertEquals(
        "invalid_scope", error(() -> swap(client, subject, TYPE, null, target, null)));
  }

  @Test
  void everyOutOfProfileRequestIsRefusedWithTheMatchingOAuthError() throws Exception {
    var f = fixture(true);
    Client client = allowExchange(f.client());
    String target = bindAudience(client, "https://api-" + client.getClientId() + ".test");
    String subject = (String) exchange(f).get("access_token");

    assertEquals("invalid_request", error(() -> swap(client, subject, "other", null, target, null)));
    assertEquals("invalid_request", error(() -> swap(client, subject, null, null, target, null)));
    assertEquals(
        "invalid_request",
        error(
            () ->
                tokenService.exchangeToken(
                    clientAuthorization(client, "client-secret"),
                    client.getClientId(),
                    null,
                    null,
                    null,
                    subject,
                    TYPE,
                    "urn:ietf:params:oauth:token-type:jwt",
                    null,
                    target,
                    null)));
    assertEquals(
        "invalid_request", error(() -> swap(client, subject, TYPE, null, target, target + "/x")));
    assertEquals("invalid_target", error(() -> swap(client, subject, TYPE, null, null, null)));
    assertEquals(
        "invalid_target", error(() -> swap(client, subject, TYPE, null, "https://nobody.test", null)));
    assertEquals("invalid_scope", error(() -> swap(client, subject, TYPE, "openid", target, null)));
    assertEquals("invalid_scope", error(() -> swap(client, subject, TYPE, "offline_access", target, null)));
    assertEquals("invalid_scope", error(() -> swap(client, subject, TYPE, "admin", target, null)));
    assertEquals("invalid_scope", error(() -> swap(client, subject, TYPE, "bad\"scope", target, null)));
    assertEquals("invalid_grant", error(() -> swap(client, "garbage", TYPE, null, target, null)));
    assertEquals(
        "invalid_grant", error(() -> swap(client, "x".repeat(60), TYPE, null, target, null)));
    assertThrows(
        OAuthJsonException.class, () -> swap(client, "", TYPE, null, target, null));

    // A token of another client, an expired one and a disabled person are all refused.
    var other = fixture(true);
    String foreign = (String) exchange(other).get("access_token");
    assertEquals("invalid_grant", error(() -> swap(client, foreign, TYPE, null, target, null)));
    jdbc.update(
        "update oidc_token set expires_at = ? where access_token = ?",
        java.sql.Timestamp.from(java.time.Instant.now().minusSeconds(5)),
        es.construk.authserver.util.TokenDigests.digest(subject));
    assertEquals("invalid_grant", error(() -> swap(client, subject, TYPE, null, target, null)));

    var disabled = fixture(true);
    Client client2 = allowExchange(disabled.client());
    String target2 = bindAudience(client2, "https://api-" + client2.getClientId() + ".test");
    String fresh = (String) exchange(disabled).get("access_token");
    assertEquals("profile email", swap(client2, fresh, TYPE, null, target2, null).get("scope"));
    var person = users.findById(disabled.user().getUserId()).orElseThrow();
    person.setEnabled(false);
    users.save(person);
    assertEquals("invalid_grant", error(() -> swap(client2, fresh, TYPE, null, target2, null)));
  }

  @Test
  void theGrantMustBeEnabledAndTheClientConfidential() throws Exception {
    var f = fixture(true);
    String subject = (String) exchange(f).get("access_token");
    assertEquals(
        "unauthorized_client",
        error(() -> swap(f.client(), subject, TYPE, null, "https://x.test", null)));
    var open = fixture(false);
    Client publicClient = allowExchange(open.client());
    String openToken = (String) exchange(open).get("access_token");
    assertThrows(
        OAuthClientAuthException.class,
        () ->
            tokenService.exchangeToken(
                null,
                publicClient.getClientId(),
                null,
                null,
                null,
                openToken,
                TYPE,
                null,
                null,
                "https://x.test",
                null));
  }
}
