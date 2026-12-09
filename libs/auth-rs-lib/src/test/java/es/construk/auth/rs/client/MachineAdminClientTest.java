package es.construk.auth.rs.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class MachineAdminClientTest {
  private static final String ISSUER = "https://auth.test/auth-server";
  private static final String BASE = ISSUER + "/provision/apps/SHOP";

  private final RestTemplate rest = new RestTemplate();
  private final MockRestServiceServer server = MockRestServiceServer.bindTo(rest).build();
  private final MutableClock clock = new MutableClock(Instant.parse("2026-11-30T10:00:00Z"));
  private final MachineAdminClient client =
      new MachineAdminClient(rest, ISSUER + "/", "shop m2m", "s3cr:et", "SHOP", "auth-server-machine", clock);

  private void expectToken(String scope, String token, int ttl) {
    String basic = "Basic " + Base64.getEncoder()
        .encodeToString("shop+m2m:s3cr%3Aet".getBytes(StandardCharsets.UTF_8));
    server.expect(requestTo(ISSUER + "/token"))
        .andExpect(method(HttpMethod.POST))
        .andExpect(header(HttpHeaders.AUTHORIZATION, basic))
        .andExpect(content().formDataContains(java.util.Map.of(
            "grant_type", "client_credentials", "scope", scope, "resource", "auth-server-machine:SHOP")))
        .andRespond(withSuccess(
            "{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" + ttl + "}",
            MediaType.APPLICATION_JSON));
  }

  @Test
  void readsAPageWithItsTotalAndReusesTheTokenUntilItIsAboutToExpire() {
    expectToken("users.read", "t1", 300);
    server.expect(requestTo(BASE + "/users?limit=2&offset=0&q=ana%20p"))
        .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer t1"))
        .andRespond(withSuccess(
            "[{\"userId\":\"u1\",\"username\":\"ana\",\"roles\":[\"member\"],\"enabled\":true,\"appBlocked\":false,\"new\":1}]",
            MediaType.APPLICATION_JSON).header("X-Total-Count", "7"));
    server.expect(requestTo(BASE + "/users/u1"))
        .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer t1"))
        .andRespond(withSuccess("{\"userId\":\"u1\",\"username\":\"ana\"}", MediaType.APPLICATION_JSON));
    expectToken("users.read", "t2", 300);
    server.expect(requestTo(BASE + "/users/u1"))
        .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer t2"))
        .andRespond(withSuccess("{\"userId\":\"u1\"}", MediaType.APPLICATION_JSON));

    var page = client.listUsers("ana p", 2, 0);
    assertEquals(7, page.total());
    assertEquals("ana", page.items().getFirst().username());
    assertEquals(List.of("member"), page.items().getFirst().roles());
    assertEquals("ana", client.getUser("u1").username());
    clock.now = clock.now.plusSeconds(271); // within 30 s of the expiry: renewed
    assertEquals("u1", client.getUser("u1").userId());
    server.verify();
  }

  @Test
  void eachOperationAsksForItsOwnScopeAndWritesCarryJson() {
    expectToken("users.block", "b", 300);
    server.expect(requestTo(BASE + "/users/u%2F1/block"))
        .andExpect(method(HttpMethod.POST))
        .andExpect(header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE))
        .andRespond(withStatus(HttpStatus.NO_CONTENT));
    expectToken("groups.members", "g", 300);
    server.expect(requestTo(BASE + "/groups/team-a/members/u1"))
        .andExpect(method(HttpMethod.PUT))
        .andRespond(withStatus(HttpStatus.NO_CONTENT));
    expectToken("roles.write", "r", 300);
    server.expect(requestTo(BASE + "/roles/sync"))
        .andExpect(content().string(org.hamcrest.Matchers.allOf(
            org.hamcrest.Matchers.containsString("\"roles\":[{\"name\":\"member\",\"description\":\"Socio\"}]"),
            org.hamcrest.Matchers.containsString("\"dryRun\":true"))))
        .andRespond(withSuccess(
            "{\"dryRun\":true,\"created\":[\"member\"],\"updated\":[],\"unchanged\":[],\"extra\":[{\"name\":\"old\",\"inUse\":true}]}",
            MediaType.APPLICATION_JSON));

    client.block("u/1");
    client.addGroupMember("team-a", "u1");
    var sync = client.syncRoles(List.of(new MachineAdminClient.Role("member", "Socio")), true);
    assertTrue(sync.dryRun());
    assertEquals(List.of("member"), sync.created());
    assertTrue(sync.extra().getFirst().inUse());
    server.verify();
  }

  @Test
  void anInvitationAsksForExistingAccountsOnlyWhenTheCallerSaysSo() {
    expectToken("users.invite", "i", 300);
    String invitation =
        "{\"id\":\"inv1\",\"email\":\"a@b.test\",\"appCode\":\"SHOP\",\"roleName\":\"member\"}";
    server.expect(requestTo(BASE + "/invitations"))
        .andExpect(method(HttpMethod.POST))
        .andExpect(content().string("{\"email\":\"a@b.test\",\"role\":\"member\"}"))
        .andRespond(withSuccess(invitation, MediaType.APPLICATION_JSON));
    server.expect(requestTo(BASE + "/invitations"))
        .andExpect(content().string(
            "{\"email\":\"a@b.test\",\"role\":\"member\",\"allowExisting\":true}"))
        .andRespond(withSuccess(invitation, MediaType.APPLICATION_JSON));

    assertEquals("inv1", client.invite("a@b.test", "member").id());
    assertEquals("member", client.invite("a@b.test", "member", true).roleName());
    server.verify();
  }

  @Test
  void redirectsUseTheirOwnScopeAndEncodeTheUriInTheQuery() {
    String view =
        "{\"clientId\":\"web\",\"redirectUris\":[\"https://a.example.test/cb\"],\"postLogoutRedirectUris\":[]}";
    expectToken("clients.redirects", "c", 300);
    server.expect(requestTo(BASE + "/clients/web/redirects"))
        .andExpect(method(HttpMethod.POST))
        .andExpect(content().string(org.hamcrest.Matchers.allOf(
            org.hamcrest.Matchers.containsString("\"uri\":\"https://a.example.test/cb\""),
            org.hamcrest.Matchers.containsString("\"kind\":\"login\""))))
        .andRespond(withSuccess(view, MediaType.APPLICATION_JSON));
    server.expect(requestTo(
            BASE + "/clients/web/redirects?uri=https%3A%2F%2Fb.example.test%2Fa%26b%3D1&kind=logout"))
        .andExpect(method(HttpMethod.DELETE))
        .andRespond(withSuccess(view, MediaType.APPLICATION_JSON));
    server.expect(requestTo(BASE + "/clients/web/redirects"))
        .andExpect(method(HttpMethod.GET))
        .andRespond(withSuccess(view, MediaType.APPLICATION_JSON));

    assertEquals(
        List.of("https://a.example.test/cb"),
        client.addRedirect("web", "https://a.example.test/cb", false).redirectUris());
    client.removeRedirect("web", "https://b.example.test/a&b=1", true);
    assertEquals("web", client.getRedirects("web").clientId());
    server.verify();
  }

  @Test
  void errorsKeepTheStableCodeAndRetryAfterAndA401ForgetsTheToken() {
    expectToken("roles.write", "r", 300);
    server.expect(requestTo(BASE + "/roles/sync"))
        .andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS)
            .header("Retry-After", "12")
            .contentType(MediaType.APPLICATION_JSON)
            .body("{\"error\":\"too_many_requests\",\"retry_after\":12}"));
    expectToken("users.read", "old", 300);
    server.expect(requestTo(BASE + "/users/u1")).andRespond(withStatus(HttpStatus.UNAUTHORIZED));
    expectToken("users.read", "new", 300);
    server.expect(requestTo(BASE + "/users/u1"))
        .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer new"))
        .andRespond(withSuccess("{\"userId\":\"u1\"}", MediaType.APPLICATION_JSON));

    var limited = assertThrows(AuthServerApiException.class, () -> client.syncRoles(List.of(), false));
    assertEquals(429, limited.status());
    assertEquals("too_many_requests", limited.code());
    assertEquals(12L, limited.retryAfterSeconds());
    var unauthorized = assertThrows(AuthServerApiException.class, () -> client.getUser("u1"));
    assertEquals(401, unauthorized.status());
    assertNull(unauthorized.code());
    assertEquals("u1", client.getUser("u1").userId());
    server.verify();
  }

  @Test
  void aRefusedTokenRequestIsReportedWithItsCode() {
    server.expect(ExpectedCount.once(), requestTo(ISSUER + "/token"))
        .andRespond(withStatus(HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON)
            .body("{\"error\":\"invalid_scope\"}"));
    var ex = assertThrows(AuthServerApiException.class, () -> client.listGroups());
    assertEquals(400, ex.status());
    assertEquals("invalid_scope", ex.code());
    assertFalse(ex.getMessage().contains("{"), "the body is not copied into the message");
  }

  @Test
  void theIssuerMustBeHttpsExceptOnLoopback() {
    assertThrows(IllegalArgumentException.class,
        () -> new MachineAdminClient(rest, "http://auth.test", "c", "s", "SHOP"));
    assertThrows(IllegalArgumentException.class,
        () -> new MachineAdminClient(rest, "https://auth.test?x=1", "c", "s", "SHOP"));
    assertThrows(IllegalArgumentException.class,
        () -> new MachineAdminClient(rest, "https://auth.test", "c", "s", " "));
    new MachineAdminClient(rest, "http://localhost:8080/auth-server", "c", "s", "SHOP");
  }

  private static final class MutableClock extends Clock {
    Instant now;

    MutableClock(Instant now) {
      this.now = now;
    }

    @Override
    public java.time.ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
