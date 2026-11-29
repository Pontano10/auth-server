package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.AttributeDefRepository;
import es.construk.authserver.jpa.repository.InvitationRepository;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.service.AdminAppWebhookService;
import es.construk.authserver.service.AdminRoleService;
import es.construk.authserver.service.BackchannelDestinationPolicy;
import es.construk.authserver.service.BackchannelHttpClient;
import es.construk.authserver.service.GroupService;
import es.construk.authserver.service.OutboxStore;
import es.construk.authserver.service.UserEventWebhookService;
import es.construk.authserver.service.UserLifecycleEvents;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

/**
 * P2.27: una aplicación gestiona su catálogo de roles por la API de máquina (solo los suyos, sin
 * borrar roles en uso) y, si lo pide, recibe por webhook los cambios de roles hechos en el portal.
 */
class MachineRoleCatalogApiTest extends SecurityFlowTestSupport {
  private static final String SECRET = "machine-client-secret";

  @MockitoBean BackchannelHttpClient http;
  @MockitoBean BackchannelDestinationPolicy destinationPolicy;
  @Autowired AttributeDefRepository defs;
  @Autowired UserGroupRepository groupRepo;
  @Autowired InvitationRepository invitations;
  @Autowired OutboxEventRepository events;
  @Autowired AdminAppWebhookService webhookAdmin;
  @Autowired UserEventWebhookService delivery;
  @Autowired TransactionTemplate tx;
  @Autowired ObjectMapper json;

  @BeforeEach
  void clean() throws Exception {
    events.deleteAll();
    reset(http, destinationPolicy);
    when(http.postJson(anyString(), anyString(), anyMap())).thenReturn(200);
  }

  record Side(App app, Client client, Role role, AttributeDef pool) {}

  Side side(String scopes) {
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    App app = new App();
    app.setCode("MR-" + suffix);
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

    Client client = new Client("mr-" + suffix);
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

  String base(Side side) {
    return "/" + side.app().getCode() + "/roles";
  }

  @Test
  void createsRenamesDescribesAndDeletesOnlyItsOwnUnusedRoles() throws Exception {
    Side a = side("roles.write users.read");
    Side b = side("roles.write");
    String write = token(a, "roles.write");

    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"tienda.gestor\",\"description\":\"Gestiona la tienda\"}"))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.name").value("tienda.gestor"))
        .andExpect(jsonPath("$.description").value("Gestiona la tienda"));
    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"tienda.gestor\"}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("role_exists"));
    for (String bad : List.of("con espacio", "", "-empieza", "x".repeat(65)))
      mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"" + bad + "\"}"))
          .andExpect(status().isUnprocessableEntity())
          .andExpect(jsonPath("$.error").value("invalid_role_name"));
    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"ok\",\"description\":\"a\\u0000b\"}"))
        .andExpect(status().isUnprocessableEntity())
        .andExpect(jsonPath("$.error").value("invalid_description"));

    // Read scope is not enough to write; another app's client cannot touch this catalog.
    mvc.perform(call(HttpMethod.POST, base(a), token(a, "users.read"), "{\"name\":\"x\"}"))
        .andExpect(status().isForbidden());
    mvc.perform(call(HttpMethod.POST, base(a), token(b, "roles.write"), "{\"name\":\"x\"}"))
        .andExpect(status().isForbidden());
    mvc.perform(call(HttpMethod.DELETE, base(a) + "/member", token(b, "roles.write"), null))
        .andExpect(status().isForbidden());
    // Never the global catalog.
    mvc.perform(call(HttpMethod.POST, "/GLOBAL/roles", write, "{\"name\":\"superadmin2\"}"))
        .andExpect(status().isForbidden());

    mvc.perform(call(HttpMethod.PATCH, base(a) + "/tienda.gestor", write, "{\"name\":\"tienda.jefe\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.name").value("tienda.jefe"))
        .andExpect(jsonPath("$.description").value("Gestiona la tienda"));
    mvc.perform(call(HttpMethod.PATCH, base(a) + "/tienda.jefe", write, "{\"name\":\"member\"}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("role_exists"));
    mvc.perform(call(HttpMethod.PATCH, base(a) + "/tienda.jefe", write, "{\"description\":\"\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.description").doesNotExist());
    mvc.perform(call(HttpMethod.PATCH, base(a) + "/nope", write, "{\"description\":\"x\"}"))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.error").value("role_not_found"));

    mvc.perform(call(HttpMethod.GET, base(a) + "/catalog", token(a, "users.read"), null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[*].name").value(org.hamcrest.Matchers.contains("member", "tienda.jefe")));
    // The old endpoint keeps answering plain names.
    mvc.perform(call(HttpMethod.GET, base(a), token(a, "users.read"), null))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0]").value("member"));

    // In use by a person: not deleted. Unused: deleted.
    member(a);
    mvc.perform(call(HttpMethod.DELETE, base(a) + "/member", write, null))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("role_in_use"));
    mvc.perform(call(HttpMethod.DELETE, base(a) + "/tienda.jefe", write, null))
        .andExpect(status().isNoContent());
    assertTrue(roles.findByAppCodeAndName(a.app().getCode(), "tienda.jefe").isEmpty());
    assertTrue(roles.findByAppCodeAndName(a.app().getCode(), "member").isPresent());
    assertTrue(roles.findByAppCodeAndName(b.app().getCode(), "member").isPresent());
  }

  @Test
  void aRoleUsedByAGroupOrAPendingInvitationIsNotDeletedAndARenameKeepsTheInvitation()
      throws Exception {
    Side a = side("roles.write");
    String write = token(a, "roles.write");
    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"grupal\"}")).andExpect(status().isCreated());
    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"invitado\"}")).andExpect(status().isCreated());

    var group = new UserGroup();
    group.setSlug("g" + UUID.randomUUID().toString().substring(0, 8));
    group.setName("Grupo");
    group.getRoles().add(roles.findByAppCodeAndName(a.app().getCode(), "grupal").orElseThrow());
    groupRepo.save(group);
    mvc.perform(call(HttpMethod.DELETE, base(a) + "/grupal", write, null))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("role_in_use"));

    var invitation = new Invitation();
    invitation.setId(UUID.randomUUID().toString());
    invitation.setSecretHash("h".repeat(64));
    invitation.setEmail("nueva@test.local");
    invitation.setAppCode(a.app().getCode());
    invitation.setRoleName("invitado");
    invitation.setInvitedBy("client:test");
    invitation.setExpiresAt(Instant.now().plusSeconds(3600));
    invitations.save(invitation);
    mvc.perform(call(HttpMethod.DELETE, base(a) + "/invitado", write, null))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("role_in_use"));
    mvc.perform(call(HttpMethod.PATCH, base(a) + "/invitado", write, "{\"name\":\"socio\"}"))
        .andExpect(status().isOk());
    assertEquals("socio", invitations.findById(invitation.getId()).orElseThrow().getRoleName());
  }

  @Test
  void syncCreatesWhatIsMissingReportsExtrasAndNeverDeletes() throws Exception {
    Side a = side("roles.write");
    String write = token(a, "roles.write");
    member(a);
    String body =
        "{\"dryRun\":true,\"roles\":[{\"name\":\"lector\",\"description\":\"Solo lee\"},{\"name\":\"editor\"}]}";
    mvc.perform(call(HttpMethod.POST, base(a) + "/sync", write, body))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.dryRun").value(true))
        .andExpect(jsonPath("$.created").value(org.hamcrest.Matchers.contains("lector", "editor")))
        .andExpect(jsonPath("$.extra[0].name").value("member"))
        .andExpect(jsonPath("$.extra[0].inUse").value(true));
    assertTrue(roles.findByAppCodeAndName(a.app().getCode(), "lector").isEmpty(), "dry run saves nothing");

    mvc.perform(call(HttpMethod.POST, base(a) + "/sync", write, body.replace("true", "false")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.created").value(org.hamcrest.Matchers.contains("lector", "editor")));
    mvc.perform(
            call(
                HttpMethod.POST,
                base(a) + "/sync",
                write,
                "{\"roles\":[{\"name\":\"lector\",\"description\":\"Lee todo\"},{\"name\":\"editor\"}]}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.updated").value(org.hamcrest.Matchers.contains("lector")))
        .andExpect(jsonPath("$.unchanged").value(org.hamcrest.Matchers.contains("editor")))
        .andExpect(jsonPath("$.created").isEmpty());
    assertEquals(
        "Lee todo",
        roles.findByAppCodeAndName(a.app().getCode(), "lector").orElseThrow().getDescription());
    assertTrue(roles.findByAppCodeAndName(a.app().getCode(), "member").isPresent(), "never deletes");

    // All or nothing: one bad name rejects the whole list.
    mvc.perform(
            call(HttpMethod.POST, base(a) + "/sync", write, "{\"roles\":[{\"name\":\"nuevo\"},{\"name\":\"mal nombre\"}]}"))
        .andExpect(status().isUnprocessableEntity());
    mvc.perform(
            call(HttpMethod.POST, base(a) + "/sync", write, "{\"roles\":[{\"name\":\"d\"},{\"name\":\"d\"}]}"))
        .andExpect(status().isUnprocessableEntity())
        .andExpect(jsonPath("$.error").value("duplicate_role"));
    mvc.perform(call(HttpMethod.POST, base(a) + "/sync", write, "{}"))
        .andExpect(status().isBadRequest());
    assertTrue(roles.findByAppCodeAndName(a.app().getCode(), "nuevo").isEmpty());
  }

  /** P2.28: simultaneous syncs of the same list queue up; none fails on the unique key. */
  @Test
  void concurrentSyncsOfTheSameRolesAllSucceedAndCreateEachRoleOnce() throws Exception {
    Side a = side("roles.write");
    String write = token(a, "roles.write");
    String body = "{\"roles\":[{\"name\":\"uno\"},{\"name\":\"dos\"},{\"name\":\"tres\"}]}";
    int callers = 6;
    var pool = java.util.concurrent.Executors.newFixedThreadPool(callers);
    var start = new java.util.concurrent.CountDownLatch(1);
    try {
      List<java.util.concurrent.Future<Integer>> results = new java.util.ArrayList<>();
      for (int i = 0; i < callers; i++)
        results.add(
            pool.submit(
                () -> {
                  start.await(10, java.util.concurrent.TimeUnit.SECONDS);
                  return mvc.perform(call(HttpMethod.POST, base(a) + "/sync", write, body))
                      .andReturn()
                      .getResponse()
                      .getStatus();
                }));
      start.countDown();
      for (var result : results)
        assertEquals(200, result.get(120, java.util.concurrent.TimeUnit.SECONDS));
    } finally {
      start.countDown();
      pool.shutdownNow();
    }
    for (String name : List.of("uno", "dos", "tres"))
      assertTrue(roles.findByAppCodeAndName(a.app().getCode(), name).isPresent(), name);
    // A create that arrives after the role exists answers the stable code, never a server error.
    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"uno\"}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("role_exists"));
  }

  @Test
  void anAppCannotHaveMoreThanTheRoleCap() throws Exception {
    Side a = side("roles.write");
    for (int i = 1; i < es.construk.authserver.service.RoleCatalogService.MAX_ROLES_PER_APP; i++) {
      Role r = new Role();
      r.setApp(a.app());
      r.setName("r" + i);
      roles.save(r);
    }
    mvc.perform(call(HttpMethod.POST, base(a), token(a, "roles.write"), "{\"name\":\"uno-mas\"}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("too_many_roles"));
  }

  @Test
  void roleEventsAreOffByDefaultAndCarryNoPersonalData() throws Exception {
    Side a = side("roles.write users.roles");
    User user = member(a);
    webhookAdmin.configure(a.app().getCode(), true, "https://hooks.example.test/in");
    String write = token(a, "roles.write");
    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"silencioso\"}")).andExpect(status().isCreated());
    assertEquals(0, events.count(), "without roleEvents a receiver never sees new event types");

    var view = webhookAdmin.configure(a.app().getCode(), true, "https://hooks.example.test/in", true);
    assertTrue(view.roleEvents());
    // An older client that only sends enabled and url keeps the option.
    assertTrue(webhookAdmin.configure(a.app().getCode(), true, "https://hooks.example.test/in").roleEvents());

    mvc.perform(call(HttpMethod.POST, base(a), write, "{\"name\":\"nuevo\"}")).andExpect(status().isCreated());
    mvc.perform(call(HttpMethod.PATCH, base(a) + "/nuevo", write, "{\"name\":\"renombrado\"}")).andExpect(status().isOk());
    mvc.perform(
            call(HttpMethod.PUT, "/" + a.app().getCode() + "/users/" + user.getUserId() + "/roles/renombrado",
                token(a, "users.roles"), null))
        .andExpect(status().isNoContent());

    var bodies = events.findAll().stream().map(e -> json.readTree(e.getPayload())).toList();
    var types = bodies.stream().map(b -> b.get("type").asString()).sorted().toList();
    assertEquals(List.of("role.created", "role.updated", "user.roles_changed"), types);
    var renamed = bodies.stream().filter(b -> b.get("type").asString().equals("role.updated")).findFirst().orElseThrow();
    assertEquals("renombrado", renamed.get("role").asString());
    assertEquals("nuevo", renamed.get("previousRole").asString());
    assertFalse(renamed.has("sub"), "a catalog change is not about a person");
    var changed = bodies.stream().filter(b -> b.get("type").asString().equals("user.roles_changed")).findFirst().orElseThrow();
    assertEquals(user.getUserId(), changed.get("sub").asString());

    // Delivered body keeps the additive fields (timeMs, role…) and signs exactly what is sent.
    var queued = events.findAll().stream()
        .filter(e -> e.getPayload().contains("previousRole")).findFirst().orElseThrow();
    assertTrue(
        delivery.deliver(new OutboxStore.Delivery(queued.getId(), UserLifecycleEvents.TYPE, queued.getPayload(), "l", 1, queued.getEventKey()))
            .success());
    var sent = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(http).postJson(eq("https://hooks.example.test/in"), sent.capture(), anyMap());
    var delivered = json.readTree(sent.getValue());
    assertEquals("nuevo", delivered.get("previousRole").asString());
    assertTrue(delivered.has("timeMs"));
    assertFalse(sent.getValue().contains("@"));

    // Turning the option off afterwards suppresses what was already queued.
    webhookAdmin.configure(a.app().getCode(), true, "https://hooks.example.test/in", false);
    clearInvocations(http);
    assertEquals(
        "ROLE_EVENTS_DISABLED",
        delivery.deliver(new OutboxStore.Delivery(queued.getId(), UserLifecycleEvents.TYPE, queued.getPayload(), "l", 2, queued.getEventKey()))
            .code());
    verifyNoInteractions(http);
  }

  @Test
  void portalChangesToRolesAndGroupsReachTheApp() throws Exception {
    Side a = side("roles.write");
    User user = member(a);
    webhookAdmin.configure(a.app().getCode(), true, "https://hooks.example.test/in", true);
    events.deleteAll();
    asSuperadmin();
    adminRoles.createRole(a.app().getCode(), new es.construk.authserver.data.request.RoleCreateRequest("portal"));
    adminRoles.updateRole(a.app().getCode(), "portal", new es.construk.authserver.data.request.RoleCreateRequest("portal2"));
    var g = groupsAdmin.create("pg" + UUID.randomUUID().toString().substring(0, 6), "Portal group");
    groupsAdmin.addRole(g.id(), a.app().getCode(), "portal2");
    groupsAdmin.addMember(g.id(), user.getUsername());
    groupsAdmin.removeMember(g.id(), user.getUserId());
    groupsAdmin.removeRole(g.id(), a.app().getCode(), "portal2");
    adminRoles.deleteRole(a.app().getCode(), "portal2");
    var types =
        events.findAll().stream()
            .map(e -> json.readTree(e.getPayload()))
            .sorted(java.util.Comparator.comparingLong(b -> b.get("timeMs").asLong()))
            .map(b -> b.get("type").asString())
            .toList();
    assertTrue(types.containsAll(List.of("role.created", "role.updated", "group.roles_changed", "user.roles_changed", "role.deleted")), types.toString());
    assertEquals(2, types.stream().filter("user.roles_changed"::equals).count(), "joined and left");
    assertEquals(2, types.stream().filter("group.roles_changed"::equals).count());
  }

  @Autowired AdminRoleService adminRoles;
  @Autowired GroupService groupsAdmin;

  void asSuperadmin() {
    var auth =
        new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
            "root", "n/a",
            List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_GLOBAL_superadmin")));
    org.springframework.security.core.context.SecurityContextHolder.getContext().setAuthentication(auth);
  }
}
