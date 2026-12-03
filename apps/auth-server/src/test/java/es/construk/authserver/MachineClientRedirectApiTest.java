package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.data.internal.SubjectType;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Audience;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ClientAudience;
import es.construk.authserver.jpa.entity.ClientAudienceId;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientScope;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;

/** P2.31 (AFORIA AF-6): una máquina gestiona las redirecciones exactas de los clientes de su app. */
class MachineClientRedirectApiTest extends SecurityFlowTestSupport {
  private static final String SECRET = "machine-client-secret";
  private static final String FIRST = "https://club-uno.example.test/callback";

  record Side(App app, Client machine, Client web) {}

  Side side(String scope, SubjectType subjectType) {
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    App app = new App();
    app.setCode("RD-" + suffix);
    app.setName("Machine redirects test");
    app = apps.save(app);
    Audience audience = new Audience();
    audience.setApp(app);
    audience.setAud("auth-server-machine:" + app.getCode());
    audience = audiences.save(audience);

    Client machine = new Client("rdm-" + suffix);
    machine.setApp(app);
    machine.setConfidential(true);
    machine.setClientSecretHash(passwords.encode(SECRET));
    machine.setAccessTokenTtl(300);
    grant(machine, "client_credentials");
    ClientScope allowed = new ClientScope();
    allowed.setClient(machine);
    allowed.setScope(scope);
    machine.getAllowedScopes().add(allowed);
    machine = clients.saveAndFlush(machine);
    ClientAudience binding = new ClientAudience();
    binding.setId(new ClientAudienceId(machine.getClientId(), audience.getId()));
    binding.setClient(machine);
    binding.setAudience(audience);
    clientAudiences.saveAndFlush(binding);

    Client web = new Client("rdw-" + suffix);
    web.setApp(app);
    web.setSubjectType(subjectType);
    grant(web, "authorization_code");
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setClient(web);
    redirect.setUri(FIRST);
    web.getRedirectUris().add(redirect);
    web = clients.saveAndFlush(web);
    return new Side(app, machine, web);
  }

  private static void grant(Client client, String type) {
    ClientGrantType grant = new ClientGrantType();
    grant.setClient(client);
    grant.setGrantType(type);
    client.getAllowedGrantTypes().add(grant);
  }

  String token(Side side, String scope) throws Exception {
    String basic =
        "Basic "
            + Base64.getEncoder()
                .encodeToString(
                    (side.machine().getClientId() + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
    MvcResult result =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .header("Authorization", basic)
                    .param("grant_type", "client_credentials")
                    .param("scope", scope))
            .andExpect(status().isOk())
            .andReturn();
    return com.jayway.jsonpath.JsonPath.read(
        result.getResponse().getContentAsString(), "$.access_token");
  }

  private String path(String appCode, String clientId) {
    return "/auth-server/provision/apps/" + appCode + "/clients/" + clientId + "/redirects";
  }

  private ResultActions add(String appCode, String clientId, String token, String uri, String kind)
      throws Exception {
    String body =
        "{\"uri\":\"" + uri.replace("\"", "\\\"") + "\"" + (kind == null ? "" : ",\"kind\":\"" + kind + "\"") + "}";
    return mvc.perform(
        post(path(appCode, clientId))
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + token)
            .contentType(MediaType.APPLICATION_JSON)
            .content(body));
  }

  private ResultActions remove(String appCode, String clientId, String token, String uri, String kind)
      throws Exception {
    var request =
        delete(path(appCode, clientId))
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + token)
            .contentType(MediaType.APPLICATION_JSON)
            .param("uri", uri);
    if (kind != null) request.param("kind", kind);
    return mvc.perform(request);
  }

  private int audited(String action, String clientId) {
    return jdbc.queryForObject(
        "select count(*) from audit_log where action = ? and target_id = ?",
        Integer.class,
        action,
        clientId);
  }

  @Test
  void addsListsAndRemovesExactUrisIdempotentlyAndAudited() throws Exception {
    Side side = side("clients.redirects", SubjectType.PUBLIC);
    String token = token(side, "clients.redirects");
    String code = side.app().getCode();
    String web = side.web().getClientId();
    String second = "https://club-dos.example.test/callback";

    add(code, web, token, second, null)
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.redirectUris.length()").value(2))
        .andExpect(jsonPath("$.redirectUris[0]").value(second));
    add(code, web, token, second, "login").andExpect(status().isOk());
    assertEquals(1, audited("MACHINE_ADD_REDIRECT_URI", web));

    add(code, web, token, "https://club-dos.example.test/", "logout")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.postLogoutRedirectUris[0]").value("https://club-dos.example.test/"));
    assertEquals(1, audited("MACHINE_ADD_POST_LOGOUT_URI", web));

    mvc.perform(get(path(code, web)).contextPath("/auth-server").header("Authorization", "Bearer " + token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.clientId").value(web))
        .andExpect(jsonPath("$.redirectUris.length()").value(2));

    remove(code, web, token, second, null)
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.redirectUris.length()").value(1));
    remove(code, web, token, second, null).andExpect(status().isOk());
    assertEquals(1, audited("MACHINE_REMOVE_REDIRECT_URI", web));
    remove(code, web, token, "https://club-dos.example.test/", "logout")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.postLogoutRedirectUris.length()").value(0));

    // The last redirect of a client that signs people in stays.
    remove(code, web, token, FIRST, "login")
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("last_redirect"));
    add(code, web, token, FIRST, "otro").andExpect(status().isBadRequest());
  }

  @Test
  void rejectsAnythingButAnExactHttpsDnsUri() throws Exception {
    Side side = side("clients.redirects", SubjectType.PUBLIC);
    String token = token(side, "clients.redirects");
    for (String bad :
        new String[] {
          "http://club.example.test/cb",
          "https://192.0.2.10/cb",
          "https://[2001:db8::1]/cb",
          "https://club.example.test/cb?next=/x",
          "https://club.example.test/cb#frag",
          "https://user@club.example.test/cb",
          "https://Club.Example.test/cb",
          "https://localhost/cb",
          "https://club.example.test:0/cb",
          "https://club..example.test/cb",
          "https://exámple.test/cb",
          "https://club.example.test/c b",
          "javascript:alert(1)",
          "/relative",
          "",
          "https://club.example.test/" + "a".repeat(520)
        }) {
      add(side.app().getCode(), side.web().getClientId(), token, bad, "login")
          .andExpect(status().isUnprocessableEntity())
          .andExpect(jsonPath("$.error").value("invalid_redirect_uri"));
    }
    add(side.app().getCode(), side.web().getClientId(), token, "https://club.example.test:8443/cb", "login")
        .andExpect(status().isOk());
  }

  @Test
  void anotherAppsClientAndAMissingOneLookTheSame() throws Exception {
    Side mine = side("clients.redirects", SubjectType.PUBLIC);
    Side other = side("clients.redirects", SubjectType.PUBLIC);
    String token = token(mine, "clients.redirects");
    String code = mine.app().getCode();

    add(code, other.web().getClientId(), token, "https://x.example.test/cb", "login")
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.error").value("client_not_found"));
    add(code, "no-existe", token, "https://x.example.test/cb", "login")
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.error").value("client_not_found"));
    // Naming the other app in the path does not help either: the token is for this one.
    add(other.app().getCode(), other.web().getClientId(), token, "https://x.example.test/cb", "login")
        .andExpect(status().isForbidden());
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from oidc_client_redirect_uri where client_id = ?",
            Integer.class,
            other.web().getClientId()));
  }

  @Test
  void stopsAtTheCapPerList() throws Exception {
    Side side = side("clients.redirects", SubjectType.PUBLIC);
    Client web = side.web();
    for (int i = 1; i < 50; i++) {
      ClientRedirectUri extra = new ClientRedirectUri();
      extra.setClient(web);
      extra.setUri("https://e" + i + ".example.test/cb");
      web.getRedirectUris().add(extra);
    }
    clients.saveAndFlush(web);
    String token = token(side, "clients.redirects");
    add(side.app().getCode(), web.getClientId(), token, "https://one-more.example.test/cb", "login")
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("too_many_redirects"));
    // The other list has its own budget.
    add(side.app().getCode(), web.getClientId(), token, "https://one-more.example.test/", "logout")
        .andExpect(status().isOk());
  }

  @Test
  void needsItsOwnScopeAndRefusesPairwiseClients() throws Exception {
    Side side = side("users.invite", SubjectType.PUBLIC);
    String token = token(side, "users.invite");
    add(side.app().getCode(), side.web().getClientId(), token, "https://x.example.test/cb", "login")
        .andExpect(status().isForbidden());

    Side pairwise = side("clients.redirects", SubjectType.PAIRWISE);
    String pairwiseToken = token(pairwise, "clients.redirects");
    add(pairwise.app().getCode(), pairwise.web().getClientId(), pairwiseToken, "https://x.example.test/cb", "login")
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("pairwise_client"));
  }
}
