package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.service.*;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

/** P2.14: eventos de ciclo de vida de usuario por webhook firmado, desde la outbox. */
class UserEventWebhookTest extends SecurityFlowTestSupport {
  @MockitoBean BackchannelHttpClient http;
  @MockitoBean BackchannelDestinationPolicy destinationPolicy;
  @MockitoBean PrivilegedStepUp stepUp;

  @Autowired AdminAppWebhookService webhookAdmin;
  @Autowired UserLifecycleEvents lifecycle;
  @Autowired UserEventWebhookService delivery;
  @Autowired AppBlockService appBlocks;
  @Autowired OutboxEventRepository events;
  @Autowired TransactionTemplate tx;
  @Autowired ObjectMapper json;

  App app;
  User member;

  @BeforeEach
  void setUp() throws Exception {
    events.deleteAll();
    reset(http, destinationPolicy);
    when(http.postJson(anyString(), anyString(), anyMap())).thenReturn(200);
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    app = new App();
    app.setCode("HOOK-" + suffix);
    app.setName("Webhook test");
    app = apps.save(app);
    Role role = new Role();
    role.setApp(app);
    role.setName("member");
    role = roles.save(role);
    member = new User();
    member.setUsername("hook-" + suffix);
    member.setPasswordHash(passwords.encode("TestPassword123!"));
    member.setPasswordChangedAt(Instant.now());
    member = users.save(member);
    UserRole ur = new UserRole();
    ur.setId(new UserRoleId(member.getUserId(), role.getId()));
    ur.setUser(member);
    ur.setRole(role);
    userRoles.save(ur);
  }

  private void publish(String type) {
    tx.executeWithoutResult(s -> lifecycle.publish(member.getUserId(), type));
  }

  @Test
  void isOffByDefaultAndQueuesNothingUntilEnabled() {
    publish(UserLifecycleEvents.BLOCKED);
    assertEquals(0, events.count());

    webhookAdmin.configure(app.getCode(), false, "https://hooks.example.test/in");
    publish(UserLifecycleEvents.BLOCKED);
    assertEquals(0, events.count());
  }

  @Test
  void enablingRequiresAnOperatorPermittedDestination() {
    doThrow(new IllegalArgumentException("no")).when(destinationPolicy).validate(anyString());
    var ex =
        assertThrows(
            org.springframework.web.server.ResponseStatusException.class,
            () -> webhookAdmin.configure(app.getCode(), true, "https://evil.example.test/x"));
    assertEquals(422, ex.getStatusCode().value());
    assertFalse(webhookAdmin.get(app.getCode()).enabled());
    assertEquals(
        400,
        assertThrows(
                org.springframework.web.server.ResponseStatusException.class,
                () -> webhookAdmin.configure(app.getCode(), true, " "))
            .getStatusCode()
            .value());
  }

  @Test
  void deliversASignedMinimalEventOnlyToLinkedAppsAndSealsTheSecret() throws Exception {
    var first = webhookAdmin.configure(app.getCode(), true, "https://hooks.example.test/in");
    assertTrue(first.secret().startsWith("whsec_"), "el primer secreto se muestra al activar");
    assertNull(webhookAdmin.configure(app.getCode(), true, "https://hooks.example.test/in").secret());
    assertNull(webhookAdmin.get(app.getCode()).secret());
    assertTrue(webhookAdmin.get(app.getCode()).hasSecret());
    String sealed = jdbc.queryForObject(
        "select secret_current from oidc_app_webhook where app_id = ?", String.class, app.getId());
    assertTrue(sealed.startsWith("enc:v2:"), "el secreto se guarda sellado");

    // Persona sin vínculo con la aplicación: no genera evento.
    User stranger = new User();
    stranger.setUsername("stranger-" + UUID.randomUUID());
    stranger.setPasswordHash(passwords.encode("TestPassword123!"));
    stranger.setPasswordChangedAt(Instant.now());
    User saved = users.save(stranger);
    tx.executeWithoutResult(s -> lifecycle.publish(saved.getUserId(), UserLifecycleEvents.BLOCKED));
    assertEquals(0, events.count());

    publish(UserLifecycleEvents.EMAIL_CHANGED);
    var queued = events.findAll();
    assertEquals(1, queued.size());
    assertTrue(queued.get(0).isEraseOnCompletion());

    var result =
        delivery.deliver(
            new OutboxStore.Delivery(
                queued.get(0).getId(), UserLifecycleEvents.TYPE, queued.get(0).getPayload(), "l", 1,
                queued.get(0).getEventKey()));
    assertTrue(result.success());

    var body = org.mockito.ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    var headers = org.mockito.ArgumentCaptor.forClass(Map.class);
    verify(http).postJson(eq("https://hooks.example.test/in"), body.capture(), headers.capture());
    var parsed = json.readTree(body.getValue());
    assertEquals("user.email_changed", parsed.get("type").asString());
    assertEquals(member.getUserId(), parsed.get("sub").asString());
    assertEquals(app.getCode(), parsed.get("app").asString());
    assertFalse(body.getValue().contains("@"), "sin correo ni datos personales");
    String signature = (String) headers.getValue().get("X-Auth-Signature");
    String secret = jdbcSecretPlain();
    long t = Long.parseLong(signature.split(",")[0].substring(2));
    assertEquals(
        "t=" + t + ",v1=" + UserEventWebhookService.sign(secret, t, body.getValue()), signature);
    assertEquals(parsed.get("id").asString(), headers.getValue().get("X-Auth-Event-Id"));
  }

  @Test
  void rotationSignsWithBothSecretsAndReturnsTheNewOneOnce() throws Exception {
    webhookAdmin.configure(app.getCode(), true, "https://hooks.example.test/in");
    String old = jdbcSecretPlain();
    var rotated = webhookAdmin.rotate(app.getCode());
    assertNotEquals(old, rotated.secret());
    assertNotNull(rotated.previousValidUntil());

    publish(UserLifecycleEvents.BLOCKED);
    var e = events.findAll().get(0);
    delivery.deliver(
        new OutboxStore.Delivery(e.getId(), UserLifecycleEvents.TYPE, e.getPayload(), "l", 1, e.getEventKey()));
    @SuppressWarnings("unchecked")
    var headers = org.mockito.ArgumentCaptor.forClass(Map.class);
    verify(http).postJson(anyString(), anyString(), headers.capture());
    String signature = (String) headers.getValue().get("X-Auth-Signature");
    assertEquals(2, signature.split("v1=").length - 1, "firma con el secreto nuevo y el anterior");
    assertFalse(webhookAdmin.get(app.getCode()).toString().contains(rotated.secret()));
  }

  @Test
  void retriesTransientFailuresDeadLettersClientErrorsAndSuppressesWhenDisabled() throws Exception {
    webhookAdmin.configure(app.getCode(), true, "https://hooks.example.test/in");
    publish(UserLifecycleEvents.UNBLOCKED);
    var e = events.findAll().get(0);
    var d = new OutboxStore.Delivery(e.getId(), UserLifecycleEvents.TYPE, e.getPayload(), "l", 1, e.getEventKey());

    when(http.postJson(anyString(), anyString(), anyMap())).thenReturn(503);
    assertTrue(delivery.deliver(d).retryable());
    when(http.postJson(anyString(), anyString(), anyMap())).thenReturn(410);
    var dead = delivery.deliver(d);
    assertFalse(dead.success());
    assertFalse(dead.retryable());
    when(http.postJson(anyString(), anyString(), anyMap())).thenThrow(new IllegalArgumentException());
    assertEquals("DESTINATION_BLOCKED", delivery.deliver(d).code());

    webhookAdmin.configure(app.getCode(), false, "https://hooks.example.test/in");
    clearInvocations(http);
    var off = delivery.deliver(d);
    assertTrue(off.success());
    verifyNoInteractions(http);
  }

  @Test
  void appLevelBlockAndGlobalBlockEmitEventsForLinkedApps() {
    webhookAdmin.configure(app.getCode(), true, "https://hooks.example.test/in");
    tx.executeWithoutResult(s -> appBlocks.block(app.getCode(), member.getUserId()));
    tx.executeWithoutResult(s -> appBlocks.block(app.getCode(), member.getUserId()));
    tx.executeWithoutResult(s -> appBlocks.unblock(app.getCode(), member.getUserId()));
    var types =
        events.findAll().stream()
            .map(x -> {
              try {
                return json.readTree(x.getPayload()).get("type").asString();
              } catch (RuntimeException ex) {
                return "?";
              }
            })
            .sorted()
            .toList();
    assertEquals(java.util.List.of("user.blocked", "user.unblocked"), types);
    // Additive fields: the block is of this app only, and milliseconds order two changes.
    for (var e : events.findAll()) {
      var body = json.readTree(e.getPayload());
      assertEquals("app", body.get("scope").asString());
      assertTrue(body.get("timeMs").asLong() >= body.get("time").asLong() * 1000);
    }
  }

  @Test
  void anAccountBlockSaysSoAndIsAnnouncedOnlyWhenTheStateChanges() {
    webhookAdmin.configure(app.getCode(), true, "https://hooks.example.test/in");
    events.deleteAll();
    tx.executeWithoutResult(s -> accountAdmin.blockUser(member.getUserId()));
    tx.executeWithoutResult(s -> accountAdmin.blockUser(member.getUserId()));
    tx.executeWithoutResult(s -> accountAdmin.unblockUser(member.getUserId()));
    tx.executeWithoutResult(s -> accountAdmin.unblockUser(member.getUserId()));
    var bodies = events.findAll().stream().map(e -> json.readTree(e.getPayload())).toList();
    assertEquals(2, bodies.size(), "a repeated block or unblock is not announced again");
    for (var body : bodies) assertEquals("account", body.get("scope").asString());
    // Events without a block keep the original shape: no scope field.
    events.deleteAll();
    tx.executeWithoutResult(
        s -> lifecycle.publish(member.getUserId(), UserLifecycleEvents.EMAIL_VERIFIED));
    assertFalse(json.readTree(events.findAll().get(0).getPayload()).has("scope"));
  }

  private String jdbcSecretPlain() {
    String sealed = jdbc.queryForObject(
        "select secret_current from oidc_app_webhook where app_id = ?", String.class, app.getId());
    return envelope.open(sealed, "app-webhook:" + app.getId());
  }

  @Autowired es.construk.authserver.security.SecretEnvelope envelope;
  @Autowired es.construk.authserver.service.AdminUserService accountAdmin;
}
