package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.ClientPostLogoutRedirectUri;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.InvitationService;
import es.construk.authserver.service.mail.MailNotifier;
import es.construk.authserver.service.OutboxStore;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.mockito.ArgumentCaptor;
import static org.mockito.ArgumentMatchers.any;
import org.mockito.Mockito;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import es.construk.authserver.service.AccountDataService;
import es.construk.sendmail.EmailClient;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.server.ResponseStatusException;

@SpringBootTest(
    properties = {
      "spring.datasource.url=${audit.jdbc.url:jdbc:h2:mem:auth-audit;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE;LOCK_TIMEOUT=10000}",
      "spring.datasource.driver-class-name=${audit.jdbc.driver:org.h2.Driver}",
      "spring.datasource.username=${audit.jdbc.username:sa}",
      "spring.datasource.password=${audit.jdbc.password:}",
      "spring.jpa.hibernate.ddl-auto=${audit.jdbc.ddl:create-drop}",
      "app.pepper=test-only-audit-pepper-with-32-characters",
      "app.key-encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "oidc.issuer=https://auth.test/auth-server",
      "oidc.allowed-origins=https://client.test",
      "sendmail.smtp.host=127.0.0.1",
      "sendmail.smtp.username=test",
      "sendmail.smtp.password=test",
      "logging.level.root=WARN"
    })
@AutoConfigureMockMvc
class InvitationTest {
  @MockitoBean EmailClient mail;
  @MockitoBean MailNotifier mailer;
  @MockitoBean es.construk.authserver.service.PrivilegedStepUp stepUp;
  @Autowired MockMvc mvc;
  @Autowired UserRepository users;
  @Autowired AppRepository apps;
  @Autowired ClientRepository clients;
  @Autowired RoleRepository roles;
  @Autowired UserRoleRepository userRoles;
  @Autowired AppAdminUserRepository appAdmins;
  @Autowired InvitationRepository invitations;
  @Autowired InvitationService service;
  @Autowired org.springframework.transaction.PlatformTransactionManager transactionManager;
  @Autowired AuditLogRepository auditLog;

  ArgumentCaptor<String> html = ArgumentCaptor.forClass(String.class);

  @BeforeEach
  void mailWorks() {
    Mockito.doAnswer(invocation -> {
          java.util.function.Supplier<?> operation = invocation.getArgument(1);
          return new org.springframework.transaction.support.TransactionTemplate(transactionManager)
              .execute(status -> operation.get());
        })
        .when(stepUp)
        .execute(Mockito.eq("INVITATION_ROLE_GRANT"), any());
    Mockito.when(mailer.send(any(), any(), any(), any(), any())).thenReturn(OutboxStore.Result.delivered());
  }

  @AfterEach
  void clear() {
    SecurityContextHolder.clearContext();
  }

  User newUser() {
    var user = new User();
    user.setUsername("inv-" + UUID.randomUUID());
    user.setPasswordHash("fixture-hash");
    user.setPasswordChangedAt(Instant.now());
    user.setEmail(user.getUsername() + "@example.test");
    return users.save(user);
  }

  void actAs(String role, User u) {
    var principal = new SecurityUser(u, java.util.List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_" + role)));
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
  }

  App newAppWithRole(String roleName) {
    var app = new App();
    app.setCode("IN" + UUID.randomUUID().toString().substring(0, 8).toUpperCase());
    app.setName("Invitation test");
    app = apps.save(app);
    var role = new Role();
    role.setApp(app);
    role.setName(roleName);
    roles.save(role);
    return app;
  }

  int statusOf(Runnable r) {
    return assertThrows(ResponseStatusException.class, r::run).getStatusCode().value();
  }

  /** Sends one invitation and returns the credential taken from the message. */
  String invite(String email, String app, String role) {
    service.invite(email, app, role);
    Mockito.verify(mailer, Mockito.atLeastOnce()).send(any(), any(), any(), html.capture(), any());
    var body = html.getValue();
    var link = body.substring(body.indexOf("invitation.html#") + "invitation.html#".length());
    return link.substring(0, link.indexOf('"'));
  }

  @Autowired UserProfileRepository profiles;

  @Test
  void offersOnlyAnUnambiguousHttpsHomeFromTheInvitedApplication() throws Exception {
    var app = newAppWithRole("staff");
    var otherApp = newAppWithRole("staff");
    registerLogoutReturns(otherApp, "https://other.example.test/");
    actAs("superadmin", newUser());
    String credential = invite("home-" + UUID.randomUUID() + "@example.test", app.getCode(), "staff");
    assertNull(service.details(credential).applicationUrl());

    registerLogoutReturns(app, "https://residence.example.test/?salida",
        "https://residence.example.test/", "http://localhost:4200/", "https://other.example.test/logout");
    mvc.perform(post("/invitation/options").with(csrf())
            .param("credential", credential).contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.applicationUrl").value("https://residence.example.test/"));

    registerLogoutReturns(app, "https://another-home.example.test/");
    assertNull(service.details(credential).applicationUrl());
  }

  private void registerLogoutReturns(App app, String... urls) {
    var client = new Client("invite-" + UUID.randomUUID());
    client.setApp(app);
    for (String url : urls) {
      var redirect = new ClientPostLogoutRedirectUri();
      redirect.setClient(client);
      redirect.setUri(url);
      client.getPostLogoutRedirectUris().add(redirect);
    }
    clients.saveAndFlush(client);
  }

  @Test
  void anInvitationKeepsTheLoginNameSeparateFromThePersonalName() throws Exception {
    var app = newAppWithRole("staff");
    String email = "profile-" + UUID.randomUUID() + "@example.test";
    String username = "staff." + UUID.randomUUID().toString().substring(0, 8);
    service.inviteAsClient("residence-test", email, app.getCode(), "staff", username, "Persona Apellidos");
    Mockito.verify(mailer, Mockito.atLeastOnce()).send(any(), any(), any(), html.capture(), any());
    String body = html.getValue();
    String link = body.substring(body.indexOf("invitation.html#") + "invitation.html#".length());
    String credential = link.substring(0, link.indexOf('"'));

    mvc.perform(post("/invitation/options").with(csrf())
            .param("credential", credential).contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username").value(username))
        .andExpect(jsonPath("$.displayName").value("Persona Apellidos"));
    mvc.perform(post("/invitation/options").with(csrf())
            .param("credential", credential.substring(0, 37) + "A".repeat(43))
            .contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isUnprocessableEntity());
    assertEquals(InvitationService.Outcome.PROFILE,
        service.accept(credential, username, "Correct-Horse-Battery-9!", "Correct-Horse-Battery-9!", "x".repeat(101)));
    assertEquals(InvitationService.Outcome.CREATED,
        service.accept(credential, username, "Correct-Horse-Battery-9!", "Correct-Horse-Battery-9!"));
    var user = users.findByUsername(username).orElseThrow();
    var profile = profiles.findById(user.getUserId()).orElseThrow();
    assertEquals("Persona Apellidos", profile.getDisplayName());
    assertEquals("Persona Apellidos", es.construk.authserver.service.IdentityClaims.forUser(
        user, java.util.List.of("profile"), user.getUserId(), profile).get("name"));
    assertEquals(username, user.getUsername());
    assertEquals(400, statusOf(() -> service.details(credential)));
  }

  @Test
  void thePersonCanClearTheSuggestedOptionalPersonalName() {
    actAs("superadmin", newUser());
    var app = newAppWithRole("staff");
    String credential = invite("clear-" + UUID.randomUUID() + "@example.test", app.getCode(), "staff");
    var pending = invitations.findById(credential.substring(0, 36)).orElseThrow();
    pending.setDisplayName("Nombre Sugerido");
    invitations.saveAndFlush(pending);
    String username = "clear." + UUID.randomUUID().toString().substring(0, 8);
    assertEquals(InvitationService.Outcome.CREATED,
        service.accept(credential, username, "Correct-Horse-Battery-9!", "Correct-Horse-Battery-9!", ""));
    assertTrue(profiles.findById(users.findByUsername(username).orElseThrow().getUserId()).isEmpty());
  }

  @Test
  void anInvitationCreatesAVerifiedAccountWithTheRoleAndWorksOnlyOnce() throws Exception {
    actAs("superadmin", newUser());
    var app = newAppWithRole("buyer");
    String email = "new-" + UUID.randomUUID() + "@example.test";
    String credential = invite(email.toUpperCase(), app.getCode(), "buyer");
    assertEquals(1, service.pending().stream().filter(i -> i.email().equals(email)).count());

    String name = "buyer-" + UUID.randomUUID().toString().substring(0, 8);
    mvc.perform(
            post("/invitation/accept")
                .with(csrf())
                .contentType("application/x-www-form-urlencoded")
                .param("credential", credential)
                .param("username", name)
                .param("newPwd", "Correct-Horse-Battery-9!")
                .param("confirmPwd", "Correct-Horse-Battery-9!"))
        .andExpect(redirectedUrl("/invitation.html?created"));
    var created = users.findByUsername(name).orElseThrow();
    assertEquals(email, created.getEmail());
    assertTrue(created.isEmailVerified());
    assertTrue(created.isEnabled());
    assertEquals(1, userRoles.findByIdUserId(created.getUserId()).size());
    assertTrue(service.pending().stream().noneMatch(i -> i.email().equals(email)));
    assertTrue(auditLog.findAll().stream().anyMatch(a -> "INVITATION_ACCEPTED".equals(a.getAction())));
    // The second use of the same link fails like any wrong link.
    assertEquals(
        InvitationService.Outcome.INVALID,
        service.accept(credential, "other-" + name, "Correct-Horse-Battery-9!", "Correct-Horse-Battery-9!"));
  }

  @Test
  void aBadFormOrAWrongCredentialCreatesNothing() throws Exception {
    actAs("superadmin", newUser());
    String credential = invite("bad-" + UUID.randomUUID() + "@example.test", null, null);
    String good = "Correct-Horse-Battery-9!";
    var existing = newUser().getUsername();
    assertEquals(InvitationService.Outcome.USERNAME, service.accept(credential, existing, good, good));
    assertEquals(InvitationService.Outcome.USERNAME, service.accept(credential, "a b", good, good));
    assertEquals(InvitationService.Outcome.USERNAME, service.accept(credential, null, good, good));
    assertEquals(InvitationService.Outcome.PASSWORD, service.accept(credential, "fine-name", good, "different"));
    assertEquals(InvitationService.Outcome.PASSWORD, service.accept(credential, "fine-name", null, null));
    assertEquals(InvitationService.Outcome.PASSWORD, service.accept(credential, "fine-name", "short", "short"));
    String wrongSecret = credential.substring(0, 37) + "A".repeat(43);
    assertEquals(InvitationService.Outcome.INVALID, service.accept(wrongSecret, "fine-name", good, good));
    assertEquals(InvitationService.Outcome.INVALID, service.accept("garbage", "fine-name", good, good));
    assertEquals(InvitationService.Outcome.INVALID, service.accept(null, "fine-name", good, good));
    assertEquals(
        InvitationService.Outcome.INVALID,
        service.accept(UUID.randomUUID() + "." + "A".repeat(43), "fine-name", good, good));
    assertTrue(users.findByUsername("fine-name").isEmpty());
    mvc.perform(
            post("/invitation/accept")
                .with(csrf())
                .contentType("application/x-www-form-urlencoded")
                .param("credential", "garbage")
                .param("username", "x")
                .param("newPwd", good)
                .param("confirmPwd", good))
        .andExpect(redirectedUrl("/invitation.html?error=credential"));
    mvc.perform(
            post("/invitation/accept?x=1")
                .with(csrf())
                .contentType("application/x-www-form-urlencoded")
                .param("credential", credential)
                .param("username", "x")
                .param("newPwd", good)
                .param("confirmPwd", good))
        .andExpect(redirectedUrl("/invitation.html?error=credential"));
    for (var path : new String[] {"username", "password"}) {
      String name = path.equals("username") ? existing : "fine-name";
      String confirm = path.equals("username") ? good : "different";
      mvc.perform(
              post("/invitation/accept")
                  .with(csrf())
                  .contentType("application/x-www-form-urlencoded")
                  .param("credential", credential)
                  .param("username", name)
                  .param("newPwd", good)
                  .param("confirmPwd", confirm))
          .andExpect(redirectedUrl("/invitation.html?error=" + path));
    }
    // The page asks for JSON so it can keep the link's secret and let the person correct the field.
    for (var path : new String[] {"username", "password"}) {
      mvc.perform(
              post("/invitation/accept")
                  .with(csrf())
                  .accept("application/json")
                  .contentType("application/x-www-form-urlencoded")
                  .param("credential", credential)
                  .param("username", path.equals("username") ? existing : "fine-name")
                  .param("newPwd", path.equals("username") ? good : "short")
                  .param("confirmPwd", path.equals("username") ? good : "short"))
          .andExpect(status().isUnprocessableEntity())
          .andExpect(jsonPath("$.outcome").value(path));
    }
    // A rejected attempt does not spend the invitation: the same link then creates the account.
    mvc.perform(
            post("/invitation/accept")
                .with(csrf())
                .accept("application/json")
                .contentType("application/x-www-form-urlencoded")
                .param("credential", credential)
                .param("username", "fine-name")
                .param("newPwd", good)
                .param("confirmPwd", good))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.outcome").value("created"));
    assertTrue(users.findByUsername("fine-name").isPresent());
  }

  @Test
  void expiredAndRevokedInvitationsAreRefusedAndSendingAgainReplacesTheOldOne() {
    actAs("superadmin", newUser());
    String email = "again-" + UUID.randomUUID() + "@example.test";
    String first = invite(email, null, null);
    String second = invite(email, null, null);
    String good = "Correct-Horse-Battery-9!";
    assertEquals(InvitationService.Outcome.INVALID, service.accept(first, "again-one", good, good));
    var pending = service.pending().stream().filter(i -> i.email().equals(email)).toList();
    assertEquals(1, pending.size());
    service.revoke(pending.get(0).id());
    assertEquals(InvitationService.Outcome.INVALID, service.accept(second, "again-one", good, good));
    assertEquals(404, statusOf(() -> service.revoke(pending.get(0).id())));
    String third = invite(email, null, null);
    var row = invitations.findById(third.substring(0, 36)).orElseThrow();
    row.setExpiresAt(Instant.now().minusSeconds(5));
    invitations.save(row);
    assertEquals(InvitationService.Outcome.INVALID, service.accept(third, "again-one", good, good));
  }

  @Test
  void whoCanInviteWhatIsLimited() {
    var superadmin = newUser();
    actAs("superadmin", superadmin);
    var mine = newAppWithRole("buyer");
    var other = newAppWithRole("buyer");
    var admin = newUser();
    var link = new AppAdminUser();
    link.setId(new AppAdminUserId(mine.getId(), admin.getUserId()));
    link.setApp(mine);
    link.setUser(admin);
    appAdmins.save(link);
    String existing = newUser().getEmail();

    assertEquals(400, statusOf(() -> service.invite("not-an-email", null, null)));
    assertEquals(400, statusOf(() -> service.invite(null, null, null)));
    assertEquals(400, statusOf(() -> service.invite("x@example.test", mine.getCode(), null)));
    assertEquals(400, statusOf(() -> service.invite("x@example.test", mine.getCode(), "nope")));
    assertEquals(400, statusOf(() -> service.invite("x@example.test", "GLOBAL", "admin")));
    assertEquals(409, statusOf(() -> service.invite(existing, null, null)));

    actAs("admin", admin);
    assertEquals(403, statusOf(() -> service.invite("x@example.test", null, null)));
    assertEquals(403, statusOf(() -> service.invite("x@example.test", other.getCode(), "buyer")));
    String email = "by-admin-" + UUID.randomUUID() + "@example.test";
    service.invite(email, mine.getCode(), "buyer");
    assertEquals(1, service.pending().stream().filter(i -> i.email().equals(email)).count());
    var id = service.pending().stream().filter(i -> i.email().equals(email)).findFirst().orElseThrow().id();

    var stranger = newUser();
    actAs("admin", stranger);
    assertEquals(403, statusOf(() -> service.revoke(id)));
    assertTrue(service.pending().stream().noneMatch(i -> i.id().equals(id)));
    actAs("superadmin", superadmin);
    assertTrue(service.pending().stream().anyMatch(i -> i.id().equals(id)));
    service.revoke(id);

    SecurityContextHolder.clearContext();
    assertEquals(401, statusOf(() -> service.invite("x@example.test", null, null)));
  }

  @Test
  void aFailedMessageRevokesTheInvitationAndTheLimitPerInviterHolds() {
    var superadmin = newUser();
    actAs("superadmin", superadmin);
    Mockito.when(mailer.send(any(), any(), any(), any(), any())).thenReturn(OutboxStore.Result.retry("SMTP_UNAVAILABLE"));
    String email = "fail-" + UUID.randomUUID() + "@example.test";
    assertEquals(502, statusOf(() -> service.invite(email, null, null)));
    assertTrue(service.pending().stream().noneMatch(i -> i.email().equals(email)));
    Mockito.when(mailer.send(any(), any(), any(), any(), any())).thenReturn(OutboxStore.Result.delivered());
    var busy = newUser();
    actAs("superadmin", busy);
    for (int i = 0; i < InvitationService.MAX_PENDING_PER_INVITER; i++)
      service.invite("many-" + i + "-" + UUID.randomUUID() + "@example.test", null, null);
    assertEquals(429, statusOf(() -> service.invite("one-more@example.test", null, null)));
  }
}
