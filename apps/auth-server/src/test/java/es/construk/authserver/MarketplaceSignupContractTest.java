package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.jayway.jsonpath.JsonPath;
import es.construk.authserver.data.config.ConfigDocument;
import es.construk.authserver.service.ConfigTransferService;
import es.construk.authserver.service.OutboxStore;
import es.construk.authserver.service.mail.MailNotifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.ObjectMapper;

/**
 * Contract with the STARGOLD marketplace (its {@code AuthServerIdentityProvider}): the official
 * {@code config/apps/marketplace.json} gives the backend a machine client that, with exactly the
 * requests the marketplace sends, invites a new person, and that person creates an account with
 * the {@code user} role of the application. App code, audiences and client ids get a random suffix so the
 * shared in-memory database of other test classes is not touched.
 */
class MarketplaceSignupContractTest extends SecurityFlowTestSupport {
  private static final String MACHINE_SECRET = "marketplace-machine-test-secret-0123456789";

  @MockitoBean MailNotifier mailer;
  @Autowired ConfigTransferService configTransfer;
  @Autowired ObjectMapper json;

  String code;
  String machineId;
  ArgumentCaptor<String> texts = ArgumentCaptor.forClass(String.class);

  @BeforeEach
  void importTheOfficialMarketplaceDocument() throws Exception {
    Mockito.when(mailer.send(any(), any(), any(), any(), any()))
        .thenReturn(OutboxStore.Result.delivered());
    String suffix = UUID.randomUUID().toString().substring(0, 8).toUpperCase();
    code = "MARKETPLACE" + suffix;
    machineId = "marketplace-machine-" + suffix.toLowerCase();
    String bffId = "marketplace-bff-" + suffix.toLowerCase();
    String text =
        Files.readString(Path.of("..", "..", "config", "apps", "marketplace.json"))
            .replace("\"MARKETPLACE\"", "\"" + code + "\"")
            .replace("auth-server-machine:MARKETPLACE", "auth-server-machine:" + code)
            .replace("\"marketplace-machine\"", "\"" + machineId + "\"")
            .replace("\"marketplace-bff\"", "\"" + bffId + "\"")
            .replace("\"marketplace-api\"", "\"marketplace-api-" + suffix.toLowerCase() + "\"");
    var document = json.readValue(text, ConfigDocument.class);
    // A superadministrator imports it, as in the portal; the marketplace calls carry no session.
    var admin =
        new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
            "bootstrap", null,
            java.util.List.of(
                new org.springframework.security.core.authority.SimpleGrantedAuthority(
                    "ROLE_GLOBAL_superadmin")));
    org.springframework.security.core.context.SecurityContextHolder.getContext().setAuthentication(admin);
    try {
      var result =
          configTransfer.importConfig(
              document,
              Map.of(machineId, MACHINE_SECRET, bffId, "marketplace-bff-test-secret-0123456789"),
              true);
      assertTrue(result.ok(), result.toString());
    } finally {
      org.springframework.security.core.context.SecurityContextHolder.clearContext();
    }
  }

  /** The token request of the marketplace: Basic, client_credentials, users.invite and its resource. */
  MvcResult machineToken(String secret) throws Exception {
    return mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .header(
                    "Authorization",
                    "Basic "
                        + Base64.getEncoder()
                            .encodeToString((machineId + ":" + secret).getBytes(StandardCharsets.UTF_8)))
                .param("grant_type", "client_credentials")
                .param("scope", "users.invite")
                .param("resource", "auth-server-machine:" + code))
        .andReturn();
  }

  String token() throws Exception {
    var result = machineToken(MACHINE_SECRET);
    assertEquals(200, result.getResponse().getStatus(), result.getResponse().getContentAsString());
    String body = result.getResponse().getContentAsString();
    Number ttl = JsonPath.read(body, "$.expires_in");
    assertTrue(ttl.longValue() > 30, "the marketplace renews 30 s before expiry");
    return JsonPath.read(body, "$.access_token");
  }

  /** Same headers as the marketplace: Bearer and JSON also on DELETE (415 without it). */
  MockHttpServletRequestBuilder call(HttpMethod method, String path, String token, String body) {
    var request =
        request(method, "/auth-server/provision/apps/" + code + "/invitations" + path)
            .contextPath("/auth-server")
            .contentType(MediaType.APPLICATION_JSON)
            .header("Authorization", "Bearer " + token);
    return body == null ? request : request.content(body);
  }

  static String invitation(String email) {
    return "{\"email\":\"" + email + "\",\"role\":\"user\",\"allowExisting\":true}";
  }

  String lastCredential() {
    Mockito.verify(mailer, Mockito.atLeastOnce()).send(any(), any(), any(), any(), texts.capture());
    var link = java.util.regex.Pattern.compile("invitation\\.html#(\\S+)").matcher(texts.getValue());
    assertTrue(link.find(), "the message carries the link");
    return link.group(1);
  }

  static MockHttpServletRequestBuilder publicPost(String path) {
    return post("/auth-server" + path)
        .contextPath("/auth-server")
        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf())
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .accept("application/json");
  }

  @Test
  void aNewPersonInvitedByTheMarketplaceCreatesAnAccountWithTheUserRole() throws Exception {
    String token = token();
    String email = "alta-" + UUID.randomUUID() + "@example.test";

    var created =
        mvc.perform(call(HttpMethod.POST, "", token, invitation(email)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.email").value(email))
            .andExpect(jsonPath("$.roleName").value("user"))
            .andReturn();
    String body = created.getResponse().getContentAsString();
    // What the marketplace reads: a string id and an expiry Instant.parse understands.
    String id = JsonPath.read(body, "$.id");
    assertFalse(id.isBlank());
    Instant expiresAt = Instant.parse(JsonPath.read(body, "$.expiresAt").toString());
    assertTrue(expiresAt.isAfter(Instant.now()));
    String credential = lastCredential();
    assertTrue(texts.getValue().contains("crear una cuenta"), "the message offers to create an account");

    String username = "alta-" + UUID.randomUUID().toString().substring(0, 8);
    mvc.perform(
            publicPost("/invitation/accept")
                .param("credential", credential)
                .param("username", username)
                .param("newPwd", "Correct-Horse-Battery-9!")
                .param("confirmPwd", "Correct-Horse-Battery-9!"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.outcome").value("created"));

    var user = users.findByUsername(username).orElseThrow();
    assertEquals(email, user.getEmail());
    assertTrue(user.isEmailVerified());
    assertTrue(user.isEnabled());
    assertTrue(userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), code, "user"));
    assertFalse(userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), code, "platform-admin"));

    // Cancelling an invitation already accepted: 404, which the marketplace takes as "nothing to do".
    mvc.perform(call(HttpMethod.DELETE, "/" + id, token, null)).andExpect(status().isNotFound());
    // The link works only once.
    mvc.perform(
            publicPost("/invitation/accept")
                .param("credential", credential)
                .param("username", username + "x")
                .param("newPwd", "Correct-Horse-Battery-9!")
                .param("confirmPwd", "Correct-Horse-Battery-9!"))
        .andExpect(status().isUnprocessableEntity());
  }

  @Test
  void invitingAgainAnAddressThatNowHasAnAccountLooksTheSameAndCreatesNoSecondAccount() throws Exception {
    String token = token();
    String email = "otra-" + UUID.randomUUID() + "@example.test";
    var first =
        mvc.perform(call(HttpMethod.POST, "", token, invitation(email)))
            .andExpect(status().isCreated())
            .andReturn();
    String username = "otra-" + UUID.randomUUID().toString().substring(0, 8);
    mvc.perform(
            publicPost("/invitation/accept")
                .param("credential", lastCredential())
                .param("username", username)
                .param("newPwd", "Correct-Horse-Battery-9!")
                .param("confirmPwd", "Correct-Horse-Battery-9!"))
        .andExpect(jsonPath("$.outcome").value("created"));

    long accounts = users.count();
    var again =
        mvc.perform(call(HttpMethod.POST, "", token, invitation(email.toUpperCase())))
            .andExpect(status().isCreated())
            .andReturn();
    Map<String, Object> a = JsonPath.read(first.getResponse().getContentAsString(), "$");
    Map<String, Object> b = JsonPath.read(again.getResponse().getContentAsString(), "$");
    assertEquals(a.keySet(), b.keySet(), "the answer does not reveal the existing account");
    lastCredential();
    assertTrue(texts.getValue().contains("Ya tienes una cuenta"));
    assertEquals(accounts, users.count());
  }

  @Test
  void aPendingInvitationIsCancelledWithTheMarketplaceRequestAndItsLinkStopsWorking() throws Exception {
    String token = token();
    String email = "anula-" + UUID.randomUUID() + "@example.test";
    var created =
        mvc.perform(call(HttpMethod.POST, "", token, invitation(email)))
            .andExpect(status().isCreated())
            .andReturn();
    String id = JsonPath.read(created.getResponse().getContentAsString(), "$.id");
    String credential = lastCredential();

    mvc.perform(call(HttpMethod.DELETE, "/" + id, token, null)).andExpect(status().is2xxSuccessful());
    mvc.perform(call(HttpMethod.GET, "", token, null))
        .andExpect(jsonPath("$[?(@.id=='" + id + "')]").isEmpty());
    mvc.perform(
            publicPost("/invitation/accept")
                .param("credential", credential)
                .param("username", "anula-" + UUID.randomUUID().toString().substring(0, 8))
                .param("newPwd", "Correct-Horse-Battery-9!")
                .param("confirmPwd", "Correct-Horse-Battery-9!"))
        .andExpect(status().isUnprocessableEntity());
    assertTrue(users.findByEmail(email).isEmpty(), "no account for a cancelled invitation");
    // Cancelling twice is 404: the marketplace treats it as already done.
    mvc.perform(call(HttpMethod.DELETE, "/" + id, token, null)).andExpect(status().isNotFound());
  }

  @Test
  void errorsKeepTheShapeTheMarketplaceTranslates() throws Exception {
    // Wrong secret: no token (the marketplace logs it and retries later).
    assertEquals(401, machineToken("wrong-secret-0123456789012345678901").getResponse().getStatus());

    String token = token();
    // A bad request is a 4xx with a short error code (the marketplace stores it as a final rejection).
    var bad =
        mvc.perform(call(HttpMethod.POST, "", token, invitation("not-an-email")))
            .andExpect(status().is4xxClientError())
            .andReturn();
    int status = bad.getResponse().getStatus();
    assertTrue(status != 401 && status != 403 && status != 429, "a rejection, not a retry: " + status);
    String error = JsonPath.read(bad.getResponse().getContentAsString(), "$.error");
    assertTrue(error.matches("[a-z_]{1,64}"), error);

    // A role the application does not have is also a final rejection.
    var role =
        mvc.perform(call(HttpMethod.POST, "", token,
                "{\"email\":\"r-" + UUID.randomUUID() + "@example.test\",\"role\":\"ghost\",\"allowExisting\":true}"))
            .andExpect(status().is4xxClientError())
            .andReturn();
    assertTrue(role.getResponse().getStatus() != 401 && role.getResponse().getStatus() != 403);

    // Without a token nothing is created.
    mvc.perform(
            request(HttpMethod.POST, "/auth-server/provision/apps/" + code + "/invitations")
                .contextPath("/auth-server")
                .contentType(MediaType.APPLICATION_JSON)
                .content(invitation("x-" + UUID.randomUUID() + "@example.test")))
        .andExpect(status().isUnauthorized());
  }
}
