package es.construk.auth.rs.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.util.Map;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class AccountApiClientTest {
  private static final String ISSUER = "https://auth.test/auth-server";

  private final RestTemplate rest = new RestTemplate();
  private final MockRestServiceServer server = MockRestServiceServer.bindTo(rest).build();
  private final AccountApiClient client = new AccountApiClient(rest, ISSUER, "shop-web", "secret", "SHOP");

  @Test
  void exchangesThePersonsTokenForAnAccountToken() {
    server.expect(requestTo(ISSUER + "/token"))
        .andExpect(method(HttpMethod.POST))
        .andExpect(header(HttpHeaders.AUTHORIZATION, Matchers.startsWith("Basic ")))
        .andExpect(content().formDataContains(Map.of(
            "grant_type", "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token", "person",
            "subject_token_type", "urn:ietf:params:oauth:token-type:access_token",
            "resource", "auth-server-account:SHOP",
            "scope", "account email")))
        .andRespond(withSuccess("{\"access_token\":\"acc\",\"token_type\":\"Bearer\"}", MediaType.APPLICATION_JSON));
    assertEquals("acc", client.exchange("person", "account email"));
    server.verify();
  }

  @Test
  void readsAndReplacesTheProfileKeepingThePhoneWhenItIsNotSent() {
    server.expect(requestTo(ISSUER + "/account/v1/profile"))
        .andExpect(method(HttpMethod.GET))
        .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer acc"))
        .andRespond(withSuccess(
            "{\"username\":\"ana\",\"email\":null,\"displayName\":\"Ana\",\"hasPhoto\":false}",
            MediaType.APPLICATION_JSON));
    server.expect(requestTo(ISSUER + "/account/v1/profile"))
        .andExpect(method(HttpMethod.PUT))
        .andExpect(content().string(Matchers.not(Matchers.containsString("phone"))))
        .andExpect(content().string(Matchers.containsString("\"displayName\":\"Ana P\"")))
        .andRespond(withSuccess("{\"username\":\"ana\",\"displayName\":\"Ana P\",\"hasPhoto\":false}",
            MediaType.APPLICATION_JSON));
    var profile = client.profile("acc");
    assertEquals("ana", profile.username());
    assertNull(profile.email());
    assertEquals("Ana P",
        client.updateProfile("acc", new AccountApiClient.ProfileUpdate("Ana P", null, null, "es", null)).displayName());
    server.verify();
  }

  @Test
  void aMissingScopeIsReportedAndIdsStayInOneSegment() {
    server.expect(requestTo(ISSUER + "/account/v1/profile"))
        .andRespond(withStatus(HttpStatus.FORBIDDEN)
            .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"insufficient_scope\", scope=\"phone\""));
    server.expect(requestTo(ISSUER + "/account/v1/consents/other%2Fapp"))
        .andExpect(method(HttpMethod.DELETE))
        .andRespond(withStatus(HttpStatus.NO_CONTENT));
    var ex = assertThrows(AuthServerApiException.class,
        () -> client.updateProfile("acc", new AccountApiClient.ProfileUpdate(null, "+34600000000", null, null, null)));
    assertEquals(403, ex.status());
    client.revokeConsent("acc", "other/app");
    server.verify();
  }

  @Test
  void buildsTheLinkToASecurityActionWithItsWayBack() {
    var url = client.actionUrl("MFA", "https://shop.test/perfil?tab=1");
    assertEquals(
        ISSUER + "/account/actions/mfa?client_id=shop-web&return_to=https%3A%2F%2Fshop.test%2Fperfil%3Ftab%3D1",
        url.toString());
    assertThrows(IllegalArgumentException.class, () -> client.actionUrl("delete-everything", "https://shop.test"));
    assertFalse(AccountApiClient.ACTIONS.isEmpty());
  }
}
