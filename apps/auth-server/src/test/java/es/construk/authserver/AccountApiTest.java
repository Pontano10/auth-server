package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.service.AccountActionService;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionAuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * P2.27: la API de cuenta solo acepta el token de una persona, con el scope {@code account} y la
 * audiencia de cuenta de la aplicación de su propio cliente; nunca deja ver datos de otras
 * aplicaciones. Las acciones de cuenta solo vuelven a direcciones de la aplicación.
 */
class AccountApiTest extends SecurityFlowTestSupport {
  @MockitoBean OpaqueTokenIntrospector introspector;
  @Autowired AccountActionService actions;

  App appA;
  App appB;
  Client clientA;
  Client clientB;
  User person;
  final Map<String, Map<String, Object>> tokens = new HashMap<>();

  @BeforeEach
  void setUp() throws Exception {
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    appA = app("ACA-" + suffix);
    appB = app("ACB-" + suffix);
    clientA = client("aca-" + suffix, appA, true);
    clientB = client("acb-" + suffix, appB, true);
    person = new User();
    person.setUsername("acc-" + suffix);
    person.setEmail(person.getUsername() + "@test.local");
    person.setPasswordHash(passwords.encode("TestPassword123!"));
    person.setPasswordChangedAt(Instant.now());
    person = users.save(person);
    String audA = "auth-server-account:" + appA.getCode();
    tokens.put("good", claims(audA, clientA.getClientId(), person.getUserId(), "account openid"));
    tokens.put("noScope", claims(audA, clientA.getClientId(), person.getUserId(), "openid"));
    tokens.put("otherApp", claims("auth-server-account:" + appB.getCode(), clientA.getClientId(), person.getUserId(), "account"));
    tokens.put("machine", claims(audA, clientA.getClientId(), clientA.getClientId(), "account"));
    when(introspector.introspect(anyString()))
        .thenAnswer(
            i -> {
              var c = tokens.get(i.<String>getArgument(0));
              if (c == null) throw new BadOpaqueTokenException("inactive");
              var authorities =
                  java.util.Arrays.stream(((String) c.get("scope")).split(" "))
                      .map(s -> new SimpleGrantedAuthority("SCOPE_" + s))
                      .toList();
              return new OAuth2IntrospectionAuthenticatedPrincipal((String) c.get("sub"), c, List.copyOf(authorities));
            });
  }

  @Test
  void aPersonManagesTheirProfileFromTheApp() throws Exception {
    mvc.perform(api(get("/auth-server/account/v1/profile"), "good"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username").value(person.getUsername()))
        .andExpect(jsonPath("$.userId").doesNotExist());
    mvc.perform(
            api(put("/auth-server/account/v1/profile"), "good")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"displayName\":\"Ana Prueba\",\"locale\":\"es\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.displayName").value("Ana Prueba"))
        .andExpect(jsonPath("$.locale").value("es"));
    mvc.perform(api(get("/auth-server/account/v1/sessions"), "good")).andExpect(status().isOk());
  }

  /** P2.27: an account token bound to a key (client with «Exigir DPoP») needs its proof. */
  @Test
  void aBoundAccountTokenIsUsedWithItsProof() throws Exception {
    var key = DpopFlowTest.newKey();
    var bound = claims("auth-server-account:" + appA.getCode(), clientA.getClientId(), person.getUserId(), "account");
    bound.put("cnf", Map.of("jkt", key.computeThumbprint().toString()));
    tokens.put("bound", bound);
    String uri = "https://auth.test/auth-server/account/v1/profile";
    String proof = DpopFlowTest.proof(key, "GET", uri, "bound");
    mvc.perform(get("/auth-server/account/v1/profile").contextPath("/auth-server")
            .header("Authorization", "DPoP bound").header("DPoP", proof))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username").value(person.getUsername()));
    mvc.perform(get("/auth-server/account/v1/profile").contextPath("/auth-server")
            .header("Authorization", "DPoP bound").header("DPoP", proof))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server/account/v1/profile").contextPath("/auth-server")
            .header("Authorization", "DPoP bound")
            .header("DPoP", DpopFlowTest.proof(DpopFlowTest.newKey(), "GET", uri, "bound")))
        .andExpect(status().isUnauthorized());
    // The same proof checks apply to an unbound token sent with the DPoP scheme: it has no key.
    mvc.perform(get("/auth-server/account/v1/profile").contextPath("/auth-server")
            .header("Authorization", "DPoP good")
            .header("DPoP", DpopFlowTest.proof(key, "GET", uri, "good")))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void contactDataNeedsItsOwnScope() throws Exception {
    String aud = "auth-server-account:" + appA.getCode();
    tokens.put("full", claims(aud, clientA.getClientId(), person.getUserId(), "account email phone"));
    tokens.put("mail", claims(aud, clientA.getClientId(), person.getUserId(), "account email"));
    mvc.perform(
            api(put("/auth-server/account/v1/profile"), "full")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"displayName\":\"Ana\",\"phone\":\"+34600000000\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.phone").value("+34600000000"))
        .andExpect(jsonPath("$.email").value(person.getEmail()));
    // Only `account`: neither the address nor the phone number leaves.
    mvc.perform(api(get("/auth-server/account/v1/profile"), "good"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username").value(person.getUsername()))
        .andExpect(jsonPath("$.displayName").value("Ana"))
        .andExpect(jsonPath("$.email").value(org.hamcrest.Matchers.nullValue()))
        .andExpect(jsonPath("$.emailVerified").value(org.hamcrest.Matchers.nullValue()))
        .andExpect(jsonPath("$.phone").value(org.hamcrest.Matchers.nullValue()));
    mvc.perform(api(get("/auth-server/account/v1/profile"), "mail"))
        .andExpect(jsonPath("$.email").value(person.getEmail()))
        .andExpect(jsonPath("$.emailVerified").isBoolean())
        .andExpect(jsonPath("$.phone").value(org.hamcrest.Matchers.nullValue()));
    // Without `phone` the number can be neither changed nor wiped by leaving it out.
    mvc.perform(
            api(put("/auth-server/account/v1/profile"), "good")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"displayName\":\"Ana\",\"phone\":\"+34611111111\"}"))
        .andExpect(status().isForbidden())
        // RFC 6750 §3.1: the app learns which scope it lacks.
        .andExpect(
            header()
                .string(
                    "WWW-Authenticate", "Bearer error=\"insufficient_scope\", scope=\"phone\""));
    mvc.perform(
            api(put("/auth-server/account/v1/profile"), "good")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"displayName\":\"Ana Prueba\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.phone").value(org.hamcrest.Matchers.nullValue()));
    mvc.perform(api(get("/auth-server/account/v1/profile"), "full"))
        .andExpect(jsonPath("$.displayName").value("Ana Prueba"))
        .andExpect(jsonPath("$.phone").value("+34600000000"));
  }

  @Test
  void onlyAPersonsAccountTokenForItsOwnAppIsAccepted() throws Exception {
    mvc.perform(api(get("/auth-server/account/v1/profile"), "noScope")).andExpect(status().isForbidden());
    mvc.perform(api(get("/auth-server/account/v1/profile"), "otherApp")).andExpect(status().isForbidden());
    mvc.perform(api(get("/auth-server/account/v1/profile"), "machine")).andExpect(status().isForbidden());
    mvc.perform(api(get("/auth-server/account/v1/profile"), "unknown")).andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server/account/v1/profile").contextPath("/auth-server"))
        .andExpect(status().isUnauthorized());
    // A portal (admin audience) token is not an account token.
    tokens.put("admin", claims("GLOBAL_ADMIN", clientA.getClientId(), person.getUserId(), "account"));
    mvc.perform(api(get("/auth-server/account/v1/profile"), "admin")).andExpect(status().isUnauthorized());
  }

  @Test
  void consentsOfOtherAppsAreNeitherShownNorRevoked() throws Exception {
    consent(clientA);
    consent(clientB);
    mvc.perform(api(get("/auth-server/account/v1/consents"), "good"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(1))
        .andExpect(jsonPath("$[0].clientId").value(clientA.getClientId()));
    mvc.perform(api(delete("/auth-server/account/v1/consents/" + clientB.getClientId()), "good"))
        .andExpect(status().isNotFound());
    assertEquals(2, consents.findByUserUserId(person.getUserId()).size());
    mvc.perform(api(delete("/auth-server/account/v1/consents/" + clientA.getClientId()), "good"))
        .andExpect(status().isNoContent());
    assertEquals(1, consents.findByUserUserId(person.getUserId()).size());
  }

  @Test
  void accountActionsOnlyReturnToTheAppsOwnAddresses() throws Exception {
    mvc.perform(
            get("/auth-server/account/actions/password")
                .contextPath("/auth-server")
                .param("client_id", clientA.getClientId())
                .param("return_to", "https://a.test/perfil?x=1"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string(
                    "Location",
                    "https://auth.test/auth-server/portal-admin/app/self?tab=security&client_id="
                        + clientA.getClientId()
                        + "&return_to=https%3A%2F%2Fa.test%2Fperfil%3Fx%3D1"));
    for (String bad : List.of("https://evil.test/", "http://a.test/perfil", "javascript:alert(1)", "https://a.test.evil.test/"))
      mvc.perform(
              get("/auth-server/account/actions/mfa")
                  .contextPath("/auth-server")
                  .param("client_id", clientA.getClientId())
                  .param("return_to", bad))
          .andExpect(status().isBadRequest());
    mvc.perform(
            get("/auth-server/account/actions/delete-everything")
                .contextPath("/auth-server")
                .param("client_id", clientA.getClientId())
                .param("return_to", "https://a.test/"))
        .andExpect(status().isNotFound());
    // Off by default: a client without the account scope gets no return button.
    Client plain = client("plain-" + UUID.randomUUID().toString().substring(0, 6), appA, false);
    assertTrue(actions.returnTarget(plain.getClientId(), "https://a.test/").isEmpty());
    var target = actions.returnTarget(clientA.getClientId(), "https://a.test/vuelta").orElseThrow();
    assertEquals("https://a.test/vuelta", target.url());
    assertNotNull(target.branding());
  }

  // === fixtures ===

  private MockHttpServletRequestBuilder api(MockHttpServletRequestBuilder request, String token) {
    return request.contextPath("/auth-server").header("Authorization", "Bearer " + token);
  }

  private Map<String, Object> claims(String aud, String clientId, String sub, String scope) {
    Map<String, Object> c = new HashMap<>();
    c.put("active", true);
    c.put("aud", aud);
    c.put("client_id", clientId);
    c.put("sub", sub);
    c.put("scope", scope);
    return c;
  }

  private App app(String code) {
    App app = new App();
    app.setCode(code);
    app.setName(code);
    return apps.save(app);
  }

  private Client client(String id, App app, boolean account) {
    Client client = new Client(id);
    client.setApp(app);
    client.setConfidential(true);
    client.setClientSecretHash(passwords.encode("client-secret-value"));
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setClient(client);
    redirect.setUri(app == appA ? "https://a.test/cb" : "https://b.test/cb");
    client.getRedirectUris().add(redirect);
    if (account) {
      ClientScope scope = new ClientScope();
      scope.setClient(client);
      scope.setScope("account");
      client.getAllowedScopes().add(scope);
    }
    return clients.saveAndFlush(client);
  }

  private void consent(Client client) {
    Consent c = new Consent();
    c.setUser(person);
    c.setClient(client);
    c.setScopes("openid account");
    consents.save(c);
  }
}
