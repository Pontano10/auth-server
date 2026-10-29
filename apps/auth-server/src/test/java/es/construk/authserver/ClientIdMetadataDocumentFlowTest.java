package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientScope;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

class ClientIdMetadataDocumentFlowTest extends SecurityFlowTestSupport {
  private static final String CLIENT_ID =
      "https://openclaw.example/.well-known/consgest-mcp.json";
  private static final String REDIRECT_URI =
      "https://openclaw.example/oauth/mcp/callback";

  @Test
  void preRegisteredMetadataUrlCompletesPublicPkceAuthorizationCodeFlow() throws Exception {
    String suffix = UUID.randomUUID().toString().replace("-", "");
    App app = new App();
    app.setCode("MCP-" + suffix);
    app.setName("OpenClaw ConsGest test client");
    app = apps.save(app);

    Client client = new Client(CLIENT_ID);
    client.setApp(app);
    client.setConfidential(false);
    client.setRequirePkce(true);
    client.setTokenEndpointAuthMethod("none");
    for (String name : List.of("authorization_code")) {
      ClientGrantType grant = new ClientGrantType();
      grant.setClient(client);
      grant.setGrantType(name);
      client.getAllowedGrantTypes().add(grant);
    }
    for (String name : List.of("openid", "mcp.read", "mcp.capture")) {
      ClientScope scope = new ClientScope();
      scope.setClient(client);
      scope.setScope(name);
      client.getAllowedScopes().add(scope);
    }
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setClient(client);
    redirect.setUri(REDIRECT_URI);
    client.getRedirectUris().add(redirect);
    clients.save(client);

    User user = new User();
    user.setUsername("mcp-user-" + suffix);
    user.setEmail("mcp-user-" + suffix + "@test.local");
    user.setPasswordHash(passwords.encode("TestPassword123!"));
    user.setPasswordChangedAt(java.time.Instant.now());
    user.setEnabled(true);
    user = users.save(user);

    String verifier = SecurityFlowTestSupport.randomCredential();
    String challenge =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
    var request =
        AuthorizeRequest.builder()
            .responseType("code")
            .clientId(CLIENT_ID)
            .redirectUri(REDIRECT_URI)
            .scope("openid mcp.read mcp.capture")
            .state("client-id-metadata-state")
            .nonce("client-id-metadata-nonce")
            .codeChallenge(challenge)
            .codeChallengeMethod("S256")
            .build();

    mvc.perform(
            get("/auth-server/.well-known/openid-configuration")
                .contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.client_id_metadata_document_supported").value(true))
        .andExpect(jsonPath("$.scopes_supported").value(org.hamcrest.Matchers.hasItem("mcp.read")))
        .andExpect(jsonPath("$.scopes_supported").value(org.hamcrest.Matchers.hasItem("mcp.capture")));
    authorizationService.validateAuthorizeParams(request);
    String code = authorizationService.issueAuthorizationCode(request, user.getUserId());
    assertNotNull(code);

    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("grant_type", "authorization_code")
                .param("client_id", CLIENT_ID)
                .param("code", code)
                .param("redirect_uri", REDIRECT_URI)
                .param("code_verifier", verifier))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.access_token").isString())
        .andExpect(jsonPath("$.scope").value("openid mcp.read mcp.capture"));
  }
}
