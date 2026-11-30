package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.jpa.repository.UserAppBlockRepository;
import es.construk.authserver.service.AppBlockService;
import es.construk.authserver.service.AuthorizationService;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

/** P2.15: administración de personas por clientes de máquina, acotada a su aplicación. */
class MachineAdminApiTest extends SecurityFlowTestSupport {
  private static final String SECRET = "machine-client-secret";

  @Autowired UserAppBlockRepository blocks;
  @Autowired AppBlockService appBlocks;
  @Autowired OutboxEventRepository outbox;
  @Autowired org.springframework.transaction.support.TransactionTemplate tx;

  record Side(App app, Client client, Role role) {}

  Side side(String... scopes) {
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    App app = new App();
    app.setCode("M2M-" + suffix);
    app.setName("Machine admin test");
    app = apps.save(app);
    Audience audience = new Audience();
    audience.setApp(app);
    audience.setAud("auth-server-machine:" + app.getCode());
    audience = audiences.save(audience);
    Role role = new Role();
    role.setApp(app);
    role.setName("member");
    role = roles.save(role);

    Client client = new Client("m2m-" + suffix);
    client.setApp(app);
    client.setConfidential(true);
    client.setClientSecretHash(passwords.encode(SECRET));
    client.setAccessTokenTtl(300);
    ClientGrantType grant = new ClientGrantType();
    grant.setClient(client);
    grant.setGrantType("client_credentials");
    client.getAllowedGrantTypes().add(grant);
    for (String scope : scopes) {
      ClientScope allowed = new ClientScope();
      allowed.setClient(client);
      allowed.setScope(scope);
      client.getAllowedScopes().add(allowed);
    }
    client = clients.saveAndFlush(client);
    ClientAudience binding = new ClientAudience();
    binding.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
    binding.setClient(client);
    binding.setAudience(audience);
    clientAudiences.saveAndFlush(binding);
    return new Side(app, client, role);
  }

  User member(Side side) {
    User user = new User();
    user.setUsername("u-" + UUID.randomUUID());
    user.setEmail(user.getUsername() + "@test.local");
    user.setPasswordHash(passwords.encode("TestPassword123!"));
    user.setPasswordChangedAt(Instant.now());
    user = users.save(user);
    UserRole ur = new UserRole();
    ur.setId(new UserRoleId(user.getUserId(), side.role().getId()));
    ur.setUser(user);
    ur.setRole(side.role());
    userRoles.save(ur);
    return user;
  }

  String token(Side side, String scope) throws Exception {
    MvcResult result =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .header("Authorization", basic(side.client()))
                    .param("grant_type", "client_credentials")
                    .param("scope", scope))
            .andExpect(status().isOk())
            .andReturn();
    return com.jayway.jsonpath.JsonPath.read(
        result.getResponse().getContentAsString(), "$.access_token");
  }

  static String basic(Client client) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((client.getClientId() + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
  }

  private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder call(
      String appCode, String userId, String action, String token) {
    var request =
        post("/auth-server/provision/apps/" + appCode + "/users/" + userId + "/" + action)
            .contextPath("/auth-server")
            .contentType(MediaType.APPLICATION_JSON);
    return token == null ? request : request.header("Authorization", "Bearer " + token);
  }

  /** P2.24: a machine client with «Exigir DPoP» uses /provision with a proof per request. */
  @Test
  void aDpopBoundMachineTokenWorksOnProvisionOnlyWithItsKey() throws Exception {
    Side a = side("users.read");
    Client client = clients.findById(a.client().getClientId()).orElseThrow();
    client.setDpopBoundAccessTokens(true);
    clients.saveAndFlush(client);
    User user = member(a);
    var key = DpopFlowTest.newKey();
    MvcResult issued =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .header("Authorization", basic(a.client()))
                    .header("DPoP", DpopFlowTest.proof(key, "POST", "https://auth.test/auth-server/token", null))
                    .param("grant_type", "client_credentials")
                    .param("scope", "users.read"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token_type").value("DPoP"))
            .andReturn();
    String token =
        com.jayway.jsonpath.JsonPath.read(issued.getResponse().getContentAsString(), "$.access_token");
    String path = "/provision/apps/" + a.app().getCode() + "/users/" + user.getUserId();
    String uri = "https://auth.test/auth-server" + path;

    String proof = DpopFlowTest.proof(key, "GET", uri, token);
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "DPoP " + token).header("DPoP", proof))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.enabled").value(true));
    // Single-use proof, the holder's key, the right address and never as a bearer token.
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "DPoP " + token).header("DPoP", proof))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "DPoP " + token)
            .header("DPoP", DpopFlowTest.proof(DpopFlowTest.newKey(), "GET", uri, token)))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "DPoP " + token)
            .header("DPoP", DpopFlowTest.proof(key, "POST", uri, token)))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "DPoP " + token))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "Bearer " + token))
        .andExpect(status().isUnauthorized());
  }

  /** A bearer machine token sent with the DPoP scheme is refused: it carries no key to check. */
  @Test
  void anUnboundMachineTokenIsNotAcceptedWithTheDpopScheme() throws Exception {
    Side a = side("users.read");
    User user = member(a);
    String token = token(a, "users.read");
    String path = "/provision/apps/" + a.app().getCode() + "/users/" + user.getUserId();
    var key = DpopFlowTest.newKey();
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "DPoP " + token)
            .header("DPoP", DpopFlowTest.proof(key, "GET", "https://auth.test/auth-server" + path, token)))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server" + path).contextPath("/auth-server")
            .header("Authorization", "Bearer " + token))
        .andExpect(status().isOk());
  }

  @Test
  void blockInTheOwnAppRevokesOnlyThatAppAndLeavesTheGlobalAccountActive() throws Exception {
    Side a = side("users.block", "users.read");
    User user = member(a);
    Side other = side("users.block");
    var otherRole = new UserRole();
    otherRole.setId(new UserRoleId(user.getUserId(), other.role().getId()));
    otherRole.setUser(user);
    otherRole.setRole(other.role());
    userRoles.save(otherRole);
    // Código sin canjear del cliente de la aplicación A y otro de la aplicación B.
    var codeA = unusedCode(user, a.client());
    var codeB = unusedCode(user, other.client());

    mvc.perform(call(a.app().getCode(), user.getUserId(), "block", token(a, "users.block")))
        .andExpect(status().isNoContent());

    assertTrue(appBlocks.isBlocked(user.getUserId(), a.app().getId()));
    assertFalse(appBlocks.isBlocked(user.getUserId(), other.app().getId()));
    assertTrue(users.findById(user.getUserId()).orElseThrow().isEnabled());
    // The backoffice can read back the state it set (and reconcile lost events).
    String read = token(a, "users.read");
    mvc.perform(get("/auth-server/provision/apps/" + a.app().getCode() + "/users/" + user.getUserId())
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + read))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.enabled").value(true))
        .andExpect(jsonPath("$.appBlocked").value(true));
    mvc.perform(get("/auth-server/provision/apps/" + a.app().getCode() + "/users")
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + read))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].appBlocked").value(true));
    assertTrue(codes.findById(codeA.getCode()).orElseThrow().isUsed());
    assertFalse(codes.findById(codeB.getCode()).orElseThrow().isUsed());
    assertEquals(
        a.client().getClientId(),
        jdbc.queryForObject(
            "select actor from audit_log where action = 'APP_BLOCK_USER' and target_id = ?",
            String.class,
            user.getUserId()));
    // Un código nuevo del cliente bloqueado ya no se canjea.
    var late = unusedCode(user, a.client());
    var thrown =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () ->
                tx.executeWithoutResult(
                    st ->
                        authorizationService.validateCodeState(
                            codes.findById(late.getCode()).orElseThrow())));
    assertEquals("invalid_grant", thrown.getCode());

    // Idempotente y reversible.
    mvc.perform(call(a.app().getCode(), user.getUserId(), "block", token(a, "users.block")))
        .andExpect(status().isNoContent());
    mvc.perform(call(a.app().getCode(), user.getUserId(), "unblock", token(a, "users.block")))
        .andExpect(status().isNoContent());
    assertFalse(appBlocks.isBlocked(user.getUserId(), a.app().getId()));
  }

  @Test
  void eachMachineClientHasItsOwnWriteBudgetPerMinute() throws Exception {
    Side a = side("users.block");
    User user = member(a);
    String token = token(a, "users.block");
    for (int i = 0; i < 60; i++)
      mvc.perform(call(a.app().getCode(), user.getUserId(), "unblock", token))
          .andExpect(status().isNoContent());
    mvc.perform(call(a.app().getCode(), user.getUserId(), "unblock", token))
        .andExpect(status().isTooManyRequests())
        .andExpect(header().exists("Retry-After"))
        // Same shape as the other business errors of /provision/**: a stable code (P2.21).
        .andExpect(jsonPath("$.error").value("too_many_requests"))
        .andExpect(jsonPath("$.retry_after").isNumber());
    // Another client keeps its own budget.
    Side b = side("users.block");
    User other = member(b);
    mvc.perform(call(b.app().getCode(), other.getUserId(), "unblock", token(b, "users.block")))
        .andExpect(status().isNoContent());
  }

  @Test
  void eachOperationNeedsItsScopeAndTheAppAudience() throws Exception {
    Side a = side("users.read", "users.block", "users.sessions.revoke");
    User user = member(a);
    String readOnly = token(a, "users.read");
    mvc.perform(call(a.app().getCode(), user.getUserId(), "block", readOnly))
        .andExpect(status().isForbidden());
    mvc.perform(call(a.app().getCode(), user.getUserId(), "sessions/revoke", token(a, "users.block")))
        .andExpect(status().isForbidden());
    mvc.perform(call(a.app().getCode(), user.getUserId(), "sessions/revoke", token(a, "users.sessions.revoke")))
        .andExpect(status().isNoContent());
    mvc.perform(call(a.app().getCode(), user.getUserId(), "block", null))
        .andExpect(status().isUnauthorized());
    mvc.perform(call(a.app().getCode(), user.getUserId(), "block", "not-a-token"))
        .andExpect(status().isUnauthorized());
    assertFalse(appBlocks.isBlocked(user.getUserId(), a.app().getId()));
  }

  @Test
  void crossAppAccessIsDeniedAndHidden() throws Exception {
    Side a = side("users.block", "users.read");
    Side b = side("users.block", "users.read");
    User ofB = member(b);
    User ofA = member(a);
    String tokenA = token(a, "users.block");

    // Cliente de A sobre la aplicación B: 403, aunque la persona exista allí.
    mvc.perform(call(b.app().getCode(), ofB.getUserId(), "block", tokenA))
        .andExpect(status().isForbidden());
    // Persona de B por la ruta de A: 404 (igual que si no existiera), nunca se bloquea.
    mvc.perform(call(a.app().getCode(), ofB.getUserId(), "block", tokenA))
        .andExpect(status().isNotFound());
    mvc.perform(call(a.app().getCode(), UUID.randomUUID().toString(), "block", tokenA))
        .andExpect(status().isNotFound());
    assertFalse(appBlocks.isBlocked(ofB.getUserId(), b.app().getId()));
    assertFalse(appBlocks.isBlocked(ofB.getUserId(), a.app().getId()));
    // Lectura: el token con users.read de A lee a los suyos y no a los de B.
    String read = token(a, "users.read");
    mvc.perform(get("/auth-server/provision/apps/" + a.app().getCode() + "/users/" + ofA.getUserId())
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + read))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.userId").value(ofA.getUserId()));
    mvc.perform(get("/auth-server/provision/apps/" + a.app().getCode() + "/users/" + ofB.getUserId())
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + read))
        .andExpect(status().isNotFound());
    mvc.perform(get("/auth-server/provision/apps/" + b.app().getCode() + "/users")
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + read))
        .andExpect(status().isForbidden());
  }

  @Test
  void aMachineTokenIsNotAcceptedOutsideProvisionAndBasicCannotBlock() throws Exception {
    Side a = side("users.block", "users.read");
    User user = member(a);
    String token = token(a, "users.block");
    mvc.perform(get("/auth-server/audiences/" + a.app().getCode())
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + token))
        .andExpect(status().isUnauthorized());
    // Las credenciales Basic del cliente no sirven para las operaciones nuevas.
    mvc.perform(call(a.app().getCode(), user.getUserId(), "block", null)
            .header("Authorization", basic(a.client())))
        .andExpect(status().is4xxClientError());
    assertFalse(appBlocks.isBlocked(user.getUserId(), a.app().getId()));
  }

  private AuthCode unusedCode(User user, Client client) {
    AuthCode code = new AuthCode();
    code.setCode(es.construk.authserver.util.TokenDigests.digest(randomCredential()));
    code.setClient(client);
    code.setUser(user);
    code.setCodeChallenge("c".repeat(43));
    code.setCodeChallengeMethod("S256");
    code.setRedirectUri("https://client.test/cb");
    code.setNonce("n");
    code.setState("s");
    code.setScopes("openid");
    code.setSecurityEpoch(user.getSecurityEpoch());
    code.setExpiresAt(Instant.now().plusSeconds(120));
    return codes.saveAndFlush(code);
  }

}
