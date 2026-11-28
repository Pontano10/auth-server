package es.construk.authserver;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

/**
 * P2.27 de extremo a extremo con tokens reales: el backend de la aplicación cambia el token de la
 * persona por uno de la API de cuenta (RFC 8693) y con él gestiona su perfil; el token original,
 * dirigido a la API de la aplicación, no sirve en la API de cuenta.
 */
class AccountApiFlowTest extends SecurityFlowTestSupport {
  @org.springframework.beans.factory.annotation.Autowired
  org.springframework.transaction.support.TransactionTemplate tx;

  @Test
  void theAppExchangesThePersonsTokenAndManagesTheProfile() throws Exception {
    Fixture f = fixture(true);
    String clientId = f.client().getClientId();
    String appCode =
        tx.execute(
            status -> {
          Client client = clients.findById(f.client().getClientId()).orElseThrow();
          App app = client.getApp();
          ClientScope account = new ClientScope();
          account.setClient(client);
          account.setScope("account");
          client.getAllowedScopes().add(account);
          ClientGrantType exchange = new ClientGrantType();
          exchange.setClient(client);
          exchange.setGrantType("urn:ietf:params:oauth:grant-type:token-exchange");
          client.getAllowedGrantTypes().add(exchange);
          client = clients.saveAndFlush(client);
          // The app's own API, selected at login with `resource` (a URI, RFC 8707).
          Audience api = new Audience();
          api.setApp(app);
          api.setAud("https://api-" + clientId.substring(7, 15) + ".client.test");
          bind(client, audiences.save(api));
          Audience accountAudience = new Audience();
          accountAudience.setApp(app);
          accountAudience.setAud("auth-server-account:" + app.getCode());
          bind(client, audiences.save(accountAudience));
          AuthCode code = codes.findAll().stream().filter(c -> c.getClient().getClientId().equals(f.client().getClientId())).findFirst().orElseThrow();
          code.setScopes("openid profile account");
          code.setResource(api.getAud());
          codes.save(code);

              return app.getCode();
            });
    Client client = clients.findById(clientId).orElseThrow();

    var issued =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .header("Authorization", basic(client))
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("grant_type", "authorization_code")
                    .param("code", f.code())
                    .param("redirect_uri", "https://client.test/cb")
                    .param("code_verifier", f.verifier()))
            .andExpect(status().isOk())
            .andReturn();
    String appToken =
        com.jayway.jsonpath.JsonPath.read(issued.getResponse().getContentAsString(), "$.access_token");

    // The app's own token is not an account token.
    mvc.perform(get("/auth-server/account/v1/profile").contextPath("/auth-server").header("Authorization", "Bearer " + appToken))
        .andExpect(status().isUnauthorized());

    var exchanged =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .header("Authorization", basic(client))
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
                    .param("subject_token", appToken)
                    .param("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
                    .param("resource", "auth-server-account:" + appCode)
                    .param("scope", "account"))
            .andExpect(status().isOk())
            .andReturn();
    String accountToken =
        com.jayway.jsonpath.JsonPath.read(exchanged.getResponse().getContentAsString(), "$.access_token");

    mvc.perform(get("/auth-server/account/v1/profile").contextPath("/auth-server").header("Authorization", "Bearer " + accountToken))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username").value(f.user().getUsername()));
    mvc.perform(
            put("/auth-server/account/v1/profile")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + accountToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"jobTitle\":\"Recepción\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.jobTitle").value("Recepción"));
  }

  private void bind(Client client, Audience audience) {
    ClientAudience binding = new ClientAudience();
    binding.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
    binding.setClient(client);
    binding.setAudience(audience);
    clientAudiences.saveAndFlush(binding);
    Client fresh = clients.findById(client.getClientId()).orElseThrow();
    fresh.setAudiencePolicyConfigured(true);
    clients.saveAndFlush(fresh);
  }

  private static String basic(Client client) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((client.getClientId() + ":client-secret").getBytes(StandardCharsets.UTF_8));
  }
}
