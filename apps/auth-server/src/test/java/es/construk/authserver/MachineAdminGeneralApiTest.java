package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.AttributeDefRepository;
import es.construk.authserver.jpa.repository.GroupAttributeRepository;
import es.construk.authserver.jpa.repository.InvitationRepository;
import es.construk.authserver.jpa.repository.UserAttributeRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.service.OutboxStore;
import es.construk.authserver.service.mail.MailNotifier;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * P2.23: la API de administración por máquina gestiona personas y grupos solo de su aplicación,
 * con un scope por tipo de operación, sin fijar contraseñas y sin revelar nada de otras apps.
 */
class MachineAdminGeneralApiTest extends SecurityFlowTestSupport {
  private static final String SECRET = "machine-client-secret";
  private static final String ALL =
      "users.read users.write users.roles users.attributes users.recovery users.invite"
          + " groups.read groups.write groups.members";

  @MockitoBean MailNotifier mailer;
  @Autowired UserGroupRepository groupRepo;
  @Autowired AttributeDefRepository defs;
  @Autowired GroupAttributeRepository groupValues;
  @Autowired UserAttributeRepository userValues;
  @Autowired InvitationRepository invitations;

  record Side(App app, Client client, Role role, AttributeDef pool) {}

  @BeforeEach
  void mail() {
    Mockito.when(mailer.send(any(), any(), any(), any(), any()))
        .thenReturn(OutboxStore.Result.delivered());
  }

  Side side(String scopes) {
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    App app = new App();
    app.setCode("MA-" + suffix);
    app.setName("Machine admin general");
    app = apps.save(app);
    Audience audience = new Audience();
    audience.setApp(app);
    audience.setAud("auth-server-machine:" + app.getCode());
    audience = audiences.save(audience);
    Role role = new Role();
    role.setApp(app);
    role.setName("member");
    role = roles.save(role);
    var pool = new AttributeDef();
    pool.setApp(app);
    pool.setKey("pool");
    pool.setLabel("Pool");
    pool = defs.save(pool);

    Client client = new Client("ma-" + suffix);
    client.setApp(app);
    client.setConfidential(true);
    client.setClientSecretHash(passwords.encode(SECRET));
    client.setAccessTokenTtl(300);
    ClientGrantType grant = new ClientGrantType();
    grant.setClient(client);
    grant.setGrantType("client_credentials");
    client.getAllowedGrantTypes().add(grant);
    for (String scope : scopes.split(" ")) {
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
    return new Side(app, client, role, pool);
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
    var result =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .header(
                        "Authorization",
                        "Basic "
                            + Base64.getEncoder()
                                .encodeToString(
                                    (side.client().getClientId() + ":" + SECRET)
                                        .getBytes(StandardCharsets.UTF_8)))
                    .param("grant_type", "client_credentials")
                    .param("scope", scope))
            .andExpect(status().isOk())
            .andReturn();
    return com.jayway.jsonpath.JsonPath.read(
        result.getResponse().getContentAsString(), "$.access_token");
  }

  MockHttpServletRequestBuilder call(HttpMethod method, String path, String token, String body) {
    var request =
        request(method, "/auth-server/provision/apps" + path)
            .contextPath("/auth-server")
            .contentType(MediaType.APPLICATION_JSON)
            .header("Authorization", "Bearer " + token);
    return body == null ? request : request.content(body);
  }

  @Test
  void aMachineCreatesPeopleWithoutPasswordsAndOnlyInItsOwnApp() throws Exception {
    Side a = side(ALL);
    Side b = side(ALL);
    String write = token(a, "users.write");
    String username = "nuevo-" + UUID.randomUUID();
    String body =
        "{\"username\":\"" + username + "\",\"email\":\"" + username + "@test.local\",\"roles\":[\"member\"]}";
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/users", write, body))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.roles[0]").value("member"));
    // Never a password chosen by the machine.
    String withPassword =
        "{\"username\":\"x-" + UUID.randomUUID() + "\",\"tempPassword\":\"Otra-Clave-Larga-123!\"}";
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/users", write, withPassword))
        .andExpect(status().isUnprocessableEntity());
    String blankPassword =
        "{\"username\":\"b-" + UUID.randomUUID() + "\",\"email\":\"b-" + UUID.randomUUID() + "@test.local\",\"tempPassword\":\" \"}";
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/users", write, blankPassword))
        .andExpect(status().isOk());
    // A read-only token cannot write; a token of app B cannot touch app A.
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/users", token(a, "users.read"), body))
        .andExpect(status().isForbidden());
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/users", token(b, "users.write"), body))
        .andExpect(status().isForbidden());
    // The person of app A is invisible to app B: same 404 as a missing one.
    var created = users.findByUsername(username).orElseThrow();
    mvc.perform(call(HttpMethod.PUT, "/" + b.app().getCode() + "/users/" + created.getUserId() + "/roles/member", token(b, "users.roles"), null))
        .andExpect(status().isNotFound());
    mvc.perform(call(HttpMethod.PUT, "/" + b.app().getCode() + "/users/nobody/roles/member", token(b, "users.roles"), null))
        .andExpect(status().isNotFound());
  }

  @Test
  void legacyIdentifiersAndMixedCaseEmailsCanKeepTheirExistingRoles() throws Exception {
    Side a = side(ALL);
    User user = member(a);
    String legacyName = "Persona Apellidos " + UUID.randomUUID();
    String legacyMail = "Persona." + UUID.randomUUID() + "@Ejemplo.test";
    user.setUsername(legacyName);
    user.setEmail(legacyMail);
    user = users.saveAndFlush(user);
    String base = "/" + a.app().getCode();
    String write = token(a, "users.write");
    String body = "{\"sub\":\"" + user.getUserId() + "\",\"username\":\"" + legacyName
        + "\",\"email\":\"" + legacyMail + "\",\"roles\":[\"member\"]}";
    mvc.perform(call(HttpMethod.POST, base + "/users", write, body))
        .andExpect(status().isOk()).andExpect(jsonPath("$.username").value(legacyName));
    assertEquals(legacyMail, users.findById(user.getUserId()).orElseThrow().getEmail());
    mvc.perform(call(HttpMethod.POST, base + "/users", write,
            body.replace(legacyName, "Otro Apellido")))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, base + "/users", write,
            "{\"username\":\"Nombre Nuevo\",\"roles\":[\"member\"]}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, base + "/invitations", token(a, "users.invite"),
            "{\"email\":\"" + legacyMail + "\",\"role\":\"member\",\"username\":\"" + legacyName + "\"}"))
        .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("email_in_use"));
  }

  @Test
  void rolesAttributesRecoveryAndRemovalStayInsideTheApp() throws Exception {
    Side a = side(ALL);
    User user = member(a);
    var admin = new Role();
    admin.setApp(a.app());
    admin.setName("admin");
    roles.save(admin);
    String base = "/" + a.app().getCode() + "/users/" + user.getUserId();

    mvc.perform(call(HttpMethod.PUT, base + "/roles/admin", token(a, "users.roles"), null))
        .andExpect(status().isNoContent());
    assertTrue(userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), a.app().getCode(), "admin"));
    mvc.perform(call(HttpMethod.PUT, base + "/roles/ghost", token(a, "users.roles"), null))
        .andExpect(status().isNotFound());
    mvc.perform(call(HttpMethod.DELETE, base + "/roles/admin", token(a, "users.roles"), null))
        .andExpect(status().isNoContent());
    assertFalse(userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), a.app().getCode(), "admin"));

    String attrs = token(a, "users.attributes");
    mvc.perform(call(HttpMethod.PUT, base + "/attributes/pool", attrs, "{\"value\":\"pool_dipu\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.value").value("pool_dipu"));
    mvc.perform(call(HttpMethod.GET, base + "/attributes", attrs, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].key").value("pool"))
        .andExpect(jsonPath("$[0].value").value("pool_dipu"));
    // A key the app does not define is not found (another app's key included).
    Side other = side(ALL);
    mvc.perform(call(HttpMethod.PUT, base + "/attributes/missing", attrs, "{\"value\":\"x\"}"))
        .andExpect(status().isNotFound());
    // The attribute value never reaches the audit log.
    assertEquals(0, jdbc.queryForObject("select count(*) from audit_log where details like '%pool_dipu%'", Integer.class));

    mvc.perform(call(HttpMethod.POST, base + "/password-recovery", token(a, "users.recovery"), null))
        .andExpect(status().isAccepted());

    mvc.perform(call(HttpMethod.DELETE, base, token(a, "users.write"), null))
        .andExpect(status().isNoContent());
    assertFalse(userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), a.app().getCode(), "member"));
    assertTrue(userValues.findForUserAndApp(user.getUserId(), a.app().getCode()).isEmpty());
    assertTrue(users.findById(user.getUserId()).orElseThrow().isEnabled(), "the global account stays");
    mvc.perform(call(HttpMethod.GET, base + "/attributes", attrs, null)).andExpect(status().isNotFound());
    assertNotNull(other);
  }

  @Test
  void aMachineManagesOnlyTheGroupsItsAppOwns() throws Exception {
    Side a = side(ALL);
    Side b = side(ALL);
    User person = member(a);
    String write = token(a, "groups.write");
    String slug = "dipu" + UUID.randomUUID().toString().substring(0, 6);
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/groups", write,
            "{\"slug\":\"" + slug + "\",\"name\":\"Diputación de Cádiz\"}"))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.owned").value(true));
    mvc.perform(call(HttpMethod.PUT, "/" + a.app().getCode() + "/groups/" + slug + "/attributes/pool", write,
            "{\"value\":\"pool_cadiz\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.attributes.pool").value("pool_cadiz"));
    mvc.perform(call(HttpMethod.PUT, "/" + a.app().getCode() + "/groups/" + slug + "/roles/member", write, null))
        .andExpect(status().isNoContent());
    String members = token(a, "groups.members");
    mvc.perform(call(HttpMethod.PUT, "/" + a.app().getCode() + "/groups/" + slug + "/members/" + person.getUserId(), members, null))
        .andExpect(status().isNoContent());
    // Someone not linked to the app cannot be pulled in.
    User stranger = member(b);
    mvc.perform(call(HttpMethod.PUT, "/" + a.app().getCode() + "/groups/" + slug + "/members/" + stranger.getUserId(), members, null))
        .andExpect(status().isNotFound());

    String read = token(a, "groups.read");
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/groups", read, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[?(@.slug=='" + slug + "')].attributes.pool").value("pool_cadiz"));
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/groups/" + slug + "/members", read, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].userId").value(person.getUserId()));

    // App B neither sees nor changes app A's group: same 404 as a missing group.
    mvc.perform(call(HttpMethod.GET, "/" + b.app().getCode() + "/groups/" + slug, token(b, "groups.read"), null))
        .andExpect(status().isNotFound());
    mvc.perform(call(HttpMethod.PATCH, "/" + b.app().getCode() + "/groups/" + slug, token(b, "groups.write"), "{\"enabled\":false}"))
        .andExpect(status().isNotFound());
    // groups.read does not write; a group named twice is a conflict.
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/groups", read, "{\"slug\":\"zz" + slug + "\",\"name\":\"x\"}"))
        .andExpect(status().isForbidden());
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/groups", write, "{\"slug\":\"" + slug + "\",\"name\":\"x\"}"))
        .andExpect(status().isConflict());

    // In a group that does not yet give a role of app A, a person an administrator put there but
    // unknown to app A is not listed to it, and blocks giving the group a role of app A.
    String bare = "x" + slug;
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/groups", write,
            "{\"slug\":\"" + bare + "\",\"name\":\"Sin rol\"}"))
        .andExpect(status().isCreated());
    var bareGroup = groupRepo.findBySlug(bare).orElseThrow();
    jdbc.update("insert into oidc_group_member (group_id, user_id) values (?, ?)", bareGroup.getId(), stranger.getUserId());
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/groups/" + bare + "/members", read, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(0));
    mvc.perform(call(HttpMethod.PUT, "/" + a.app().getCode() + "/groups/" + bare + "/roles/member", write, null))
        .andExpect(status().isForbidden());

    var g = groupRepo.findBySlug(slug).orElseThrow();
    // If an administrator gives the group a role of another app, the machine can no longer add or remove members.
    jdbc.update("insert into oidc_group_role (group_id, role_id) values (?, ?)", g.getId(), b.role().getId());
    mvc.perform(call(HttpMethod.PUT, "/" + a.app().getCode() + "/groups/" + slug + "/members/" + member(a).getUserId(), members, null))
        .andExpect(status().isForbidden());
    mvc.perform(call(HttpMethod.DELETE, "/" + a.app().getCode() + "/groups/" + slug + "/members/" + person.getUserId(), members, null))
        .andExpect(status().isForbidden());

    mvc.perform(call(HttpMethod.PATCH, "/" + a.app().getCode() + "/groups/" + slug, write, "{\"enabled\":false}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.enabled").value(false));
  }

  @Test
  void invitationsCarryAnAppRoleAndTheClientAsInviter() throws Exception {
    Side a = side(ALL);
    String email = "inv-" + UUID.randomUUID() + "@test.local";
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/invitations", token(a, "users.invite"),
            "{\"email\":\"" + email + "\",\"role\":\"member\"}"))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.appCode").value(a.app().getCode()));
    var stored = invitations.findAll().stream().filter(i -> i.getEmail().equals(email)).findFirst().orElseThrow();
    assertEquals("client:" + a.client().getClientId(), stored.getInvitedBy());
    String username = "residence." + UUID.randomUUID().toString().substring(0, 8);
    String profileEmail = "profile-" + email;
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/invitations", token(a, "users.invite"),
            "{\"email\":\"" + profileEmail + "\",\"role\":\"member\",\"username\":\"" + username
                + "\",\"displayName\":\"Persona Apellidos\"}"))
        .andExpect(status().isCreated());
    var named = invitations.findAll().stream().filter(i -> i.getEmail().equals(profileEmail)).findFirst().orElseThrow();
    assertEquals(username, named.getUsername());
    assertEquals("Persona Apellidos", named.getDisplayName());

    // Only roles of its own app.
    mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/invitations", token(a, "users.invite"),
            "{\"email\":\"o-" + email + "\",\"role\":\"ghost\"}"))
        .andExpect(status().isBadRequest());
  }

  /**
   * P2.29 (AFORIA AF-9): con {@code allowExisting} la respuesta es la misma tenga o no cuenta el
   * correo; nada se concede hasta que la persona abre su enlace, que añade el rol a su cuenta sin
   * crear otra ni iniciar sesión. Sin la opción, el contrato de siempre ({@code 409}).
   */
  @Test
  void anInvitationToAnAddressWithAnAccountLooksTheSameAndAddsTheRoleOnlyWhenAccepted() throws Exception {
    Side a = side(ALL);
    Side other = side(ALL);
    String path = "/" + a.app().getCode() + "/invitations";
    String invite = token(a, "users.invite");
    User known = member(other); // has an account through another application, none in this one
    known.setEmailVerifiedAt(Instant.now());
    known.setVerifiedEmailVersion(known.getEmailVersion());
    known = users.save(known);
    String unknown = "new-" + UUID.randomUUID() + "@test.local";

    // The contract of always: without the option an address in use is refused.
    mvc.perform(call(HttpMethod.POST, path, invite,
            "{\"email\":\"" + known.getEmail() + "\",\"role\":\"member\"}"))
        .andExpect(status().isConflict());

    var texts = org.mockito.ArgumentCaptor.forClass(String.class);
    var fields = new java.util.ArrayList<java.util.Set<String>>();
    for (String email : java.util.List.of(known.getEmail(), unknown)) {
      var result =
          mvc.perform(call(HttpMethod.POST, path, invite,
                  "{\"email\":\"" + email + "\",\"role\":\"member\",\"allowExisting\":true}"))
              .andExpect(status().isCreated())
              .andExpect(jsonPath("$.email").value(email))
              .andExpect(jsonPath("$.roleName").value("member"))
              .andReturn();
      java.util.Map<String, Object> body =
          com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$");
      fields.add(body.keySet());
    }
    assertEquals(fields.get(0), fields.get(1), "both answers carry the same fields");
    Mockito.verify(mailer, Mockito.atLeast(2)).send(any(), any(), any(), any(), texts.capture());
    String forKnown = texts.getAllValues().get(texts.getAllValues().size() - 2);
    String forUnknown = texts.getAllValues().get(texts.getAllValues().size() - 1);
    assertTrue(forKnown.contains("Ya tienes una cuenta"));
    assertTrue(forUnknown.contains("crear una cuenta"));
    // Both are pending and nothing was granted: the application cannot tell them apart.
    mvc.perform(call(HttpMethod.GET, path, invite, null))
        .andExpect(jsonPath("$[?(@.email=='" + known.getEmail() + "')]").isNotEmpty())
        .andExpect(jsonPath("$[?(@.email=='" + unknown + "')]").isNotEmpty());
    assertFalse(userRoles.existsByUserIdAndAppCodeAndRoleName(known.getUserId(), a.app().getCode(), "member"));
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/users/" + known.getUserId(),
            token(a, "users.read"), null))
        .andExpect(status().isNotFound());

    String credential = credentialIn(forKnown);
    // The page learns from the link, and only from it, that there is nothing to create.
    mvc.perform(publicPost("/invitation/options").param("credential", credential))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.existing").value(true));
    mvc.perform(publicPost("/invitation/options").param("credential", credentialIn(forUnknown)))
        .andExpect(jsonPath("$.existing").value(false));
    // Creating a second account with that address stays impossible.
    mvc.perform(
            publicPost("/invitation/accept")
                .accept("application/json")
                .param("credential", credential)
                .param("username", "dup-" + UUID.randomUUID().toString().substring(0, 8))
                .param("newPwd", "Correct-Horse-Battery-9!")
                .param("confirmPwd", "Correct-Horse-Battery-9!"))
        .andExpect(status().isUnprocessableEntity());
    // A wrong secret, the proof in the query or a link for an address without account: same answer.
    mvc.perform(publicPost("/invitation/join")
            .param("credential", credential.substring(0, 37) + "A".repeat(43)))
        .andExpect(status().isUnprocessableEntity())
        .andExpect(jsonPath("$.outcome").value("credential"));
    mvc.perform(publicPost("/invitation/join?x=1").param("credential", credential))
        .andExpect(status().isUnprocessableEntity());
    mvc.perform(publicPost("/invitation/join").param("credential", credentialIn(forUnknown)))
        .andExpect(status().isUnprocessableEntity());
    assertFalse(userRoles.existsByUserIdAndAppCodeAndRoleName(known.getUserId(), a.app().getCode(), "member"));

    long accountsBefore = users.count();
    mvc.perform(publicPost("/invitation/join").param("credential", credential))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.outcome").value("joined"));
    assertTrue(userRoles.existsByUserIdAndAppCodeAndRoleName(known.getUserId(), a.app().getCode(), "member"));
    assertEquals(accountsBefore, users.count(), "no account is created");
    assertTrue(
        userRoles.existsByUserIdAndAppCodeAndRoleName(known.getUserId(), other.app().getCode(), "member"),
        "the roles of the other application are untouched");
    // Single use.
    mvc.perform(publicPost("/invitation/join").param("credential", credential))
        .andExpect(status().isUnprocessableEntity());
    mvc.perform(call(HttpMethod.GET, path, invite, null))
        .andExpect(jsonPath("$[?(@.email=='" + known.getEmail() + "')]").isEmpty());

    // An account whose address was never verified is not matched by the link.
    User unverified = member(other);
    mvc.perform(call(HttpMethod.POST, path, invite,
            "{\"email\":\"" + unverified.getEmail() + "\",\"role\":\"member\",\"allowExisting\":true}"))
        .andExpect(status().isCreated());
    Mockito.verify(mailer, Mockito.atLeast(3)).send(any(), any(), any(), any(), texts.capture());
    String late = credentialIn(texts.getValue());
    mvc.perform(publicPost("/invitation/join").param("credential", late))
        .andExpect(status().isUnprocessableEntity());
    assertFalse(userRoles.existsByUserIdAndAppCodeAndRoleName(unverified.getUserId(), a.app().getCode(), "member"));
  }

  private static String credentialIn(String mailText) {
    var link = java.util.regex.Pattern.compile("invitation\\.html#(\\S+)").matcher(mailText);
    assertTrue(link.find(), "the message carries the link");
    return link.group(1);
  }

  private static MockHttpServletRequestBuilder publicPost(String path) {
    return post("/auth-server" + path)
        .contextPath("/auth-server")
        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf())
        .contentType(MediaType.APPLICATION_FORM_URLENCODED);
  }

  /** Residencia AR-6: una máquina anula una invitación pendiente de su aplicación y solo de ella. */
  @Test
  void aMachineListsAndRevokesOnlyItsOwnAppsPendingInvitations() throws Exception {
    Side a = side(ALL);
    Side b = side(ALL);
    String inviteA = token(a, "users.invite");
    String inviteB = token(b, "users.invite");
    String typo = "typo-" + UUID.randomUUID() + "@test.local";
    var created =
        mvc.perform(call(HttpMethod.POST, "/" + a.app().getCode() + "/invitations", inviteA,
                "{\"email\":\"" + typo + "\",\"role\":\"member\"}"))
            .andExpect(status().isCreated())
            .andReturn();
    String id = com.jayway.jsonpath.JsonPath.read(created.getResponse().getContentAsString(), "$.id");
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/invitations", inviteA, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(1))
        .andExpect(jsonPath("$[0].id").value(id))
        .andExpect(jsonPath("$[0].email").value(typo));
    // Another application neither sees it nor can withdraw it: the same 404 as a missing one.
    mvc.perform(call(HttpMethod.GET, "/" + b.app().getCode() + "/invitations", inviteB, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(0));
    mvc.perform(call(HttpMethod.DELETE, "/" + b.app().getCode() + "/invitations/" + id, inviteB, null))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.error").value("invitation_not_found"));
    // Nor can it use its token against the other application's URL.
    mvc.perform(call(HttpMethod.DELETE, "/" + a.app().getCode() + "/invitations/" + id, inviteB, null))
        .andExpect(status().isForbidden());
    // Another scope of its own app is not enough.
    mvc.perform(call(HttpMethod.DELETE, "/" + a.app().getCode() + "/invitations/" + id, token(a, "users.read"), null))
        .andExpect(status().isForbidden());
    assertTrue(invitations.findById(id).orElseThrow().getRevokedAt() == null);

    mvc.perform(call(HttpMethod.DELETE, "/" + a.app().getCode() + "/invitations/" + id, inviteA, null))
        .andExpect(status().isNoContent());
    assertTrue(invitations.findById(id).orElseThrow().getRevokedAt() != null);
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from audit_log where action = 'REVOKE_INVITATION' and target_id = ? and actor = ?",
            Integer.class,
            id,
            a.client().getClientId()));
    // Once withdrawn it is no longer pending: a second call is a 404 and the list is empty.
    mvc.perform(call(HttpMethod.DELETE, "/" + a.app().getCode() + "/invitations/" + id, inviteA, null))
        .andExpect(status().isNotFound());
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/invitations", inviteA, null))
        .andExpect(jsonPath("$.length()").value(0));
  }

  @Test
  void theUserListCanBePagedAndSearchedWithoutChangingTheDefault() throws Exception {
    Side a = side(ALL);
    for (int i = 0; i < 3; i++) member(a);
    String read = token(a, "users.read");
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/users", read, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(3))
        .andExpect(header().doesNotExist("X-Total-Count"));
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/users?limit=2&offset=1", read, null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(2))
        .andExpect(header().string("X-Total-Count", "3"));
    mvc.perform(call(HttpMethod.GET, "/" + a.app().getCode() + "/users?limit=0", read, null))
        .andExpect(status().isBadRequest());
  }

  @Test
  void edgeCasesOfPeopleAndGroupsAreRefusedOrIdempotent() throws Exception {
    Side a = side(ALL);
    User user = member(a);
    String app = "/" + a.app().getCode();
    String base = app + "/users/" + user.getUserId();
    String roles = token(a, "users.roles");
    // Granting twice and revoking a role the person lacks change nothing.
    mvc.perform(call(HttpMethod.PUT, base + "/roles/member", roles, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.DELETE, base + "/roles/ghost", roles, null)).andExpect(status().isNoContent());
    // A blank or oversized id is the same 404.
    mvc.perform(call(HttpMethod.PUT, app + "/users/" + "x".repeat(65) + "/roles/member", roles, null))
        .andExpect(status().isNotFound());
    // An empty value clears the person's attribute.
    String attrs = token(a, "users.attributes");
    mvc.perform(call(HttpMethod.PUT, base + "/attributes/pool", attrs, "{\"value\":\"p1\"}")).andExpect(status().isOk());
    mvc.perform(call(HttpMethod.PUT, base + "/attributes/pool", attrs, "{\"value\":\"p2\"}"))
        .andExpect(jsonPath("$.value").value("p2"));
    mvc.perform(call(HttpMethod.PUT, base + "/attributes/pool", attrs, "{\"value\":\"  \"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.value").doesNotExist());
    mvc.perform(call(HttpMethod.PUT, base + "/attributes/pool", attrs, "{}")).andExpect(status().isOk());
    mvc.perform(call(HttpMethod.GET, base + "/attributes", token(a, "users.read"), null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].value").doesNotExist());

    String write = token(a, "groups.write");
    mvc.perform(call(HttpMethod.POST, app + "/groups", write, "{\"slug\":\"Mal\",\"name\":\"x\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, app + "/groups", write, "{\"name\":\"x\"}"))
        .andExpect(status().isBadRequest());
    String slug = "g" + UUID.randomUUID().toString().substring(0, 8);
    mvc.perform(call(HttpMethod.POST, app + "/groups", write, "{\"slug\":\"" + slug + "\",\"name\":\"  \"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, app + "/groups", write, "{\"slug\":\"" + slug + "\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, app + "/groups", write, "{\"slug\":\"" + slug + "\",\"name\":\"" + "n".repeat(81) + "\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, app + "/groups", write, "{\"slug\":\"" + slug + "\",\"name\":\"Uno\"}"))
        .andExpect(status().isCreated());
    String g = app + "/groups/" + slug;
    // Rename only; the same enabled state is a plain update; re-enable after disabling.
    mvc.perform(call(HttpMethod.PATCH, g, write, "{\"name\":\"Dos\",\"enabled\":true}"))
        .andExpect(jsonPath("$.name").value("Dos"));
    mvc.perform(call(HttpMethod.PATCH, g, write, "{\"enabled\":false}")).andExpect(jsonPath("$.enabled").value(false));
    mvc.perform(call(HttpMethod.PATCH, g, write, "{\"enabled\":true}")).andExpect(jsonPath("$.enabled").value(true));
    mvc.perform(call(HttpMethod.PATCH, app + "/groups/nope", write, "{}")).andExpect(status().isNotFound());
    // Group attribute: set, overwrite, clear; unknown key is 404.
    mvc.perform(call(HttpMethod.PUT, g + "/attributes/pool", write, "{\"value\":\"a\"}")).andExpect(status().isOk());
    mvc.perform(call(HttpMethod.PUT, g + "/attributes/pool", write, "{\"value\":\"b\"}"))
        .andExpect(jsonPath("$.attributes.pool").value("b"));
    mvc.perform(call(HttpMethod.PUT, g + "/attributes/pool", write, "{}"))
        .andExpect(jsonPath("$.attributes.pool").doesNotExist());
    mvc.perform(call(HttpMethod.PUT, g + "/attributes/pool", write, "{\"value\":\"\"}")).andExpect(status().isOk());
    mvc.perform(call(HttpMethod.PUT, g + "/attributes/ghost", write, "{\"value\":\"x\"}")).andExpect(status().isNotFound());
    // Group roles: twice is idempotent, unknown is 404, revoke twice is idempotent.
    mvc.perform(call(HttpMethod.PUT, g + "/roles/member", write, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.PUT, g + "/roles/member", write, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.PUT, g + "/roles/ghost", write, null)).andExpect(status().isNotFound());
    mvc.perform(call(HttpMethod.DELETE, g + "/roles/member", write, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.DELETE, g + "/roles/member", write, null)).andExpect(status().isNoContent());
    // Members: add twice, remove twice.
    String members = token(a, "groups.members");
    String m = g + "/members/" + user.getUserId();
    mvc.perform(call(HttpMethod.PUT, m, members, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.PUT, m, members, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.GET, g, token(a, "groups.read"), null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.owned").value(true));
    mvc.perform(call(HttpMethod.DELETE, m, members, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.DELETE, m, members, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.GET, g + "/members", token(a, "groups.read"), null))
        .andExpect(jsonPath("$.length()").value(0));

    // A group owned by nobody but carrying this app's role is listed, not owned, and not editable.
    var shared = new UserGroup();
    shared.setSlug("s" + UUID.randomUUID().toString().substring(0, 8));
    shared.setName("Compartido");
    shared = groupRepo.save(shared);
    jdbc.update("insert into oidc_group_role (group_id, role_id) values (?, ?)", shared.getId(), a.role().getId());
    mvc.perform(call(HttpMethod.GET, app + "/groups/" + shared.getSlug(), token(a, "groups.read"), null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.owned").value(false));
    mvc.perform(call(HttpMethod.GET, app + "/groups/" + shared.getSlug() + "/members", token(a, "groups.read"), null))
        .andExpect(status().isNotFound());

    // Removing a person from the app also drops them from the app's own groups, and nothing else.
    Side b = side(ALL);
    var foreignRole = new UserRole();
    foreignRole.setId(new UserRoleId(user.getUserId(), b.role().getId()));
    foreignRole.setUser(user);
    foreignRole.setRole(b.role());
    userRoles.save(foreignRole);
    jdbc.update("insert into oidc_group_member (group_id, user_id) values (?, ?)", shared.getId(), user.getUserId());
    mvc.perform(call(HttpMethod.PUT, base + "/roles/member", roles, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.DELETE, base + "/roles/member", roles, null)).andExpect(status().isNoContent());
    assertTrue(userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), b.app().getCode(), "member"));
    mvc.perform(call(HttpMethod.PUT, base + "/roles/member", roles, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.PUT, m, members, null)).andExpect(status().isNoContent());
    mvc.perform(call(HttpMethod.DELETE, base, token(a, "users.write"), null)).andExpect(status().isNoContent());
    assertTrue(userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), b.app().getCode(), "member"));
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from oidc_group_member where group_id = ? and user_id = ?",
            Integer.class,
            shared.getId(),
            user.getUserId()));
    jdbc.update("delete from oidc_group_member where group_id = ?", shared.getId());
    assertEquals(
        0,
        jdbc.queryForObject(
            "select count(*) from oidc_group_member where user_id = ?", Integer.class, user.getUserId()));
  }

  @Test
  void listingAndInvitationsValidateTheirInput() throws Exception {
    Side a = side(ALL);
    User one = member(a);
    User noMail = member(a);
    noMail.setEmail(null);
    users.save(noMail);
    String app = "/" + a.app().getCode();
    String read = token(a, "users.read");
    mvc.perform(call(HttpMethod.GET, app + "/users?q=" + one.getUsername().substring(0, 12).toUpperCase(), read, null))
        .andExpect(status().isOk())
        .andExpect(header().string("X-Total-Count", "1"));
    mvc.perform(call(HttpMethod.GET, app + "/users?q=" + one.getEmail(), read, null))
        .andExpect(header().string("X-Total-Count", "1"));
    mvc.perform(call(HttpMethod.GET, app + "/users?offset=1", read, null))
        .andExpect(status().isOk())
        .andExpect(header().string("X-Total-Count", "2"));
    mvc.perform(call(HttpMethod.GET, app + "/users?q=" + "x".repeat(101), read, null))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.GET, app + "/users?limit=501", read, null)).andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.GET, app + "/users?offset=-1", read, null)).andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.GET, app + "/roles", token(a, "users.roles"), null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0]").value("member"));

    String invite = token(a, "users.invite");
    mvc.perform(call(HttpMethod.POST, app + "/invitations", invite, "{\"email\":\"not-an-email\",\"role\":\"member\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, app + "/invitations", invite, "{\"role\":\"member\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, app + "/invitations", invite,
            "{\"email\":\"" + "a".repeat(250) + "@t.es\",\"role\":\"member\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(call(HttpMethod.POST, app + "/invitations", invite, "{\"email\":\"r-" + UUID.randomUUID() + "@test.local\"}"))
        .andExpect(status().isBadRequest());
    // An address that already has an account is a conflict.
    mvc.perform(call(HttpMethod.POST, app + "/invitations", invite, "{\"email\":\"" + one.getEmail() + "\",\"role\":\"member\"}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("email_in_use"));
    // Inviting the same address twice revokes the first invitation.
    String email = "twice-" + UUID.randomUUID() + "@test.local";
    for (int i = 0; i < 2; i++)
      mvc.perform(call(HttpMethod.POST, app + "/invitations", invite, "{\"email\":\"" + email + "\",\"role\":\"member\"}"))
          .andExpect(status().isCreated());
    assertEquals(1, invitations.findAll().stream().filter(x -> x.getEmail().equals(email) && x.getRevokedAt() != null).count());
    // If the mail cannot be sent, the invitation is withdrawn.
    Mockito.when(mailer.send(any(), any(), any(), any(), any()))
        .thenReturn(OutboxStore.Result.dead("SMTP_REJECTED"));
    String failed = "fail-" + UUID.randomUUID() + "@test.local";
    mvc.perform(call(HttpMethod.POST, app + "/invitations", invite, "{\"email\":\"" + failed + "\",\"role\":\"member\"}"))
        .andExpect(status().isBadGateway());
    assertTrue(invitations.findAll().stream().filter(x -> x.getEmail().equals(failed)).allMatch(x -> x.getRevokedAt() != null));
  }
}
