package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.AdminAttributeService;
import es.construk.authserver.service.AttributeClaims;
import org.junit.jupiter.api.AfterEach;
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
class AttributesTest {
  @MockitoBean EmailClient mail;
  @Autowired UserRepository users;
  @Autowired AppRepository apps;
  @Autowired AudienceRepository audiences;
  @Autowired AppAdminUserRepository appAdmins;
  @Autowired AdminAttributeService attributes;
  @Autowired AttributeClaims claims;
  @Autowired AccountDataService accountData;
  @Autowired JdbcTemplate jdbc;
  @Autowired AuditLogRepository auditLog;
  @Autowired ClientRepository clientRepository;
  @Autowired es.construk.authserver.service.GroupService groupService;
  @Autowired es.construk.authserver.service.AdminAppService appService;

  String newUser() {
    var user = new User();
    user.setUsername("at-" + UUID.randomUUID());
    user.setPasswordHash("fixture-hash");
    user.setPasswordChangedAt(Instant.now());
    user.setEmail(user.getUsername() + "@example.test");
    return users.save(user).getUserId();
  }

  App newApp() {
    var app = new App();
    app.setCode("AT" + UUID.randomUUID().toString().substring(0, 8).toUpperCase());
    app.setName("Attr test");
    return apps.save(app);
  }

  void actAs(String role, User principalUser) {
    var user = principalUser == null ? users.findById(newUser()).orElseThrow() : principalUser;
    var principal =
        new SecurityUser(user, java.util.List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_" + role)));
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
  }

  @AfterEach
  void clear() {
    SecurityContextHolder.clearContext();
  }

  int statusOf(Runnable r) {
    return assertThrows(ResponseStatusException.class, r::run).getStatusCode().value();
  }

  @Test
  void definitionsAreValidatedAndLimited() {
    actAs("superadmin", null);
    var app = newApp();
    String code = app.getCode();
    assertEquals(400, statusOf(() -> attributes.create(code, "Bad Key", "x", "STRING")));
    assertEquals(400, statusOf(() -> attributes.create(code, null, "x", "STRING")));
    assertEquals(400, statusOf(() -> attributes.create(code, "ok", " ", "STRING")));
    assertEquals(400, statusOf(() -> attributes.create(code, "ok", null, "STRING")));
    assertEquals(400, statusOf(() -> attributes.create(code, "ok", "x", "DATE")));
    assertEquals(400, statusOf(() -> attributes.create(code, "ok", "x", null)));
    assertEquals(404, statusOf(() -> attributes.create("NOPE", "ok", "x", "STRING")));
    var def = attributes.create(code, "department", "Departamento", "string");
    assertEquals("STRING", def.type());
    assertEquals(409, statusOf(() -> attributes.create(code, "department", "Otra", "STRING")));
    assertEquals("Área", attributes.rename(code, def.id(), " Área ").label());
    assertEquals(404, statusOf(() -> attributes.rename(code, 999_999L, "x")));
    for (int i = 1; i < AdminAttributeService.MAX_PER_APP; i++)
      attributes.create(code, "k" + i, "K" + i, "STRING");
    assertEquals(409, statusOf(() -> attributes.create(code, "one_more", "x", "STRING")));
    assertEquals(AdminAttributeService.MAX_PER_APP, attributes.definitions(code).size());
    assertEquals(404, statusOf(() -> attributes.definitions("NOPE")));
  }

  @Test
  void valuesAreTypedClearedAndNeverWrittenToTheAudit() {
    actAs("superadmin", null);
    var app = newApp();
    String code = app.getCode();
    var text = attributes.create(code, "department", "Departamento", "STRING");
    var number = attributes.create(code, "employee_number", "Nº", "NUMBER");
    var flag = attributes.create(code, "contractor", "Externo", "BOOLEAN");
    String user = newUser();
    assertEquals("Compras", attributes.set(user, text.id(), "  Compras ").value());
    assertEquals("42.5", attributes.set(user, number.id(), "42.50").value());
    assertEquals("true", attributes.set(user, flag.id(), "TRUE").value());
    assertEquals(400, statusOf(() -> attributes.set(user, number.id(), "abc")));
    assertEquals(400, statusOf(() -> attributes.set(user, number.id(), "1".repeat(33))));
    assertEquals(400, statusOf(() -> attributes.set(user, number.id(), "1e1000000000")));
    assertEquals(400, statusOf(() -> attributes.set(user, flag.id(), "yes")));
    assertEquals(400, statusOf(() -> attributes.set(user, text.id(), "a".repeat(257))));
    assertEquals(400, statusOf(() -> attributes.set(user, text.id(), "a\u0007b")));
    assertEquals(404, statusOf(() -> attributes.set(user, 999_999L, "x")));
    assertEquals(404, statusOf(() -> attributes.set(UUID.randomUUID().toString(), text.id(), "x")));
    assertEquals(404, statusOf(() -> attributes.forUser(UUID.randomUUID().toString())));
    assertEquals("Ventas", attributes.set(user, text.id(), "Ventas").value());
    var listed = attributes.forUser(user).stream().filter(v -> v.appCode().equals(code)).toList();
    assertEquals(3, listed.size());
    assertEquals("Ventas", listed.stream().filter(v -> v.key().equals("department")).findFirst().orElseThrow().value());
    assertNull(attributes.set(user, text.id(), "  ").value());
    attributes.set(user, text.id(), null);
    assertNull(attributes.forUser(user).stream().filter(v -> v.defId().equals(text.id())).findFirst().orElseThrow().value());
    assertTrue(auditLog.findAll().stream().anyMatch(a -> "SET_USER_ATTRIBUTE".equals(a.getAction())));
    assertTrue(
        auditLog.findAll().stream()
            .noneMatch(a -> a.getDetails() != null && (a.getDetails().contains("Ventas") || a.getDetails().contains("Compras"))));
    attributes.delete(code, flag.id());
    assertEquals(404, statusOf(() -> attributes.delete(code, flag.id())));
    assertEquals(0, jdbc.queryForObject("select count(*) from oidc_user_attribute where def_id=?", Integer.class, flag.id()));
  }

  @Test
  void anAdminOnlyManagesTheAppsTheyAdminister() {
    actAs("superadmin", null);
    var mine = newApp();
    var other = newApp();
    var myDef = attributes.create(mine.getCode(), "team", "Equipo", "STRING");
    var otherDef = attributes.create(other.getCode(), "team", "Equipo", "STRING");
    var adminUser = users.findById(newUser()).orElseThrow();
    var link = new AppAdminUser();
    link.setId(new AppAdminUserId(mine.getId(), adminUser.getUserId()));
    link.setApp(mine);
    link.setUser(adminUser);
    appAdmins.save(link);
    String user = newUser();
    attributes.set(user, otherDef.id(), "secreto");

    actAs("admin", adminUser);
    assertEquals("A", attributes.set(user, myDef.id(), "A").value());
    assertEquals(403, statusOf(() -> attributes.set(user, otherDef.id(), "B")));
    assertEquals(403, statusOf(() -> attributes.definitions(other.getCode())));
    var seen = attributes.forUser(user);
    assertTrue(seen.stream().anyMatch(v -> v.defId().equals(myDef.id())));
    assertTrue(seen.stream().noneMatch(v -> v.defId().equals(otherDef.id())));
  }

  @Test
  void tokensCarryTheAttributesOnlyWhenTheClientAsksForTheScope() {
    actAs("superadmin", null);
    var app = newApp();
    String code = app.getCode();
    var text = attributes.create(code, "department", "Departamento", "STRING");
    var number = attributes.create(code, "employee_number", "Nº", "NUMBER");
    var flag = attributes.create(code, "contractor", "Externo", "BOOLEAN");
    String user = newUser();
    var client = Mockito.mock(Client.class);
    Mockito.when(client.getApp()).thenReturn(app);

    assertTrue(claims.claims(client, user, "openid", "x").isEmpty());
    assertTrue(claims.claims(client, user, "openid attributes", "x").isEmpty());
    attributes.set(user, text.id(), "Compras");
    attributes.set(user, number.id(), "7");
    attributes.set(user, flag.id(), "false");
    var map = (java.util.Map<?, ?>) claims.claims(client, user, "openid attributes", "x").get(AttributeClaims.CLAIM);
    assertEquals("Compras", map.get("department"));
    assertEquals(new java.math.BigDecimal("7"), map.get("employee_number"));
    assertEquals(false, map.get("contractor"));
    assertTrue(claims.claims(client, user, "openid", "x").isEmpty());
    assertTrue(claims.claims(client, user, null, "x").isEmpty());

    var other = newApp();
    var aud = new Audience();
    aud.setApp(app);
    aud.setAud("https://api." + code.toLowerCase() + ".test");
    audiences.save(aud);
    var foreign = Mockito.mock(Client.class);
    Mockito.when(foreign.getApp()).thenReturn(other);
    assertFalse(claims.claims(foreign, user, "openid attributes", aud.getAud()).isEmpty());
    assertTrue(claims.claims(foreign, user, "openid attributes", "unknown").isEmpty());
    var noApp = Mockito.mock(Client.class);
    assertTrue(claims.claims(noApp, user, "openid attributes", "unknown").isEmpty());
  }

  @Test
  void theExportListsTheAttributesAndErasingRemovesThem() {
    actAs("superadmin", null);
    var app = newApp();
    var def = attributes.create(app.getCode(), "department", "Departamento", "STRING");
    String user = newUser();
    attributes.set(user, def.id(), "Compras");
    var list = (java.util.List<?>) accountData.export(user).get("atributos");
    assertEquals(1, list.size());
    accountData.erase(user);
    assertEquals(0, jdbc.queryForObject("select count(*) from oidc_user_attribute where user_id=?", Integer.class, user));
  }

  final java.util.Map<String, String> appOf = new java.util.HashMap<>();

  Client newClient(App app) {
    var client = new Client();
    client.setClientId("at-client-" + UUID.randomUUID());
    client.setApp(app);
    appOf.put(client.getClientId(), app.getCode());
    return clientRepository.save(client);
  }

  @SuppressWarnings("unchecked")
  java.util.Map<String, Object> resolved(Client stored, String user, String scope) {
    var client = Mockito.mock(Client.class);
    Mockito.when(client.getApp()).thenReturn(apps.findByCode(appOf.get(stored.getClientId())).orElseThrow());
    Mockito.when(client.getClientId()).thenReturn(stored.getClientId());
    var map = claims.claims(client, user, scope, "none");
    return map.isEmpty() ? java.util.Map.of() : (java.util.Map<String, Object>) map.get(AttributeClaims.CLAIM);
  }

  @Test
  void theEffectiveValueIsResolvedUserThenActiveGroupThenClientThenDefault() {
    actAs("superadmin", null);
    var app = newApp();
    String code = app.getCode();
    var schema = attributes.create(code, "schema", "Esquema", "STRING");
    var quota = attributes.create(code, "quota", "Cuota", "NUMBER");
    var beta = attributes.create(code, "beta", "Beta", "BOOLEAN");
    var client = newClient(app);
    var otherClient = newClient(app);
    var user = users.findById(newUser()).orElseThrow();
    String scope = "openid attributes";

    // Nothing set: no claim.
    assertTrue(resolved(client, user.getUserId(), scope).isEmpty());

    // App default.
    assertEquals("public", attributes.setDefault(code, schema.id(), " public ").defaultValue());
    assertEquals("10", attributes.setDefault(code, quota.id(), "10.0").defaultValue());
    assertEquals(400, statusOf(() -> attributes.setDefault(code, beta.id(), "maybe")));
    assertEquals(404, statusOf(() -> attributes.setDefault("NOPE", beta.id(), "true")));
    var r = resolved(client, user.getUserId(), scope);
    assertEquals("public", r.get("schema"));
    assertEquals(new java.math.BigDecimal("10"), r.get("quota"));
    assertFalse(r.containsKey("beta"));

    // Client value overrides the default, only for that client.
    assertEquals("client_a", attributes.setForClient(code, client.getClientId(), schema.id(), "client_a").value());
    attributes.setForClient(code, client.getClientId(), beta.id(), "TRUE");
    assertEquals("client_a", resolved(client, user.getUserId(), scope).get("schema"));
    assertEquals(true, resolved(client, user.getUserId(), scope).get("beta"));
    assertEquals("public", resolved(otherClient, user.getUserId(), scope).get("schema"));
    assertEquals(2, attributes.forClient(code, client.getClientId()).stream().filter(v -> v.value() != null).count());

    // Active group overrides the client.
    var groupA = groupService.create("ga-" + UUID.randomUUID().toString().substring(0, 8), "A");
    groupService.addMember(groupA.id(), user.getUsername());
    groupService.setAttribute(groupA.id(), schema.id(), "group_a");
    assertEquals("group_a", resolved(client, user.getUserId(), scope).get("schema"));

    // With two groups and no selection the group level is skipped; a group:<slug> selects one.
    var groupB = groupService.create("gb-" + UUID.randomUUID().toString().substring(0, 8), "B");
    groupService.addMember(groupB.id(), user.getUsername());
    groupService.setAttribute(groupB.id(), schema.id(), "group_b");
    assertEquals("client_a", resolved(client, user.getUserId(), scope).get("schema"));
    assertEquals("group_b", resolved(client, user.getUserId(), scope + " group:" + groupB.slug()).get("schema"));

    // The user's own value wins over everything.
    attributes.set(user.getUserId(), schema.id(), "mine");
    assertEquals("mine", resolved(client, user.getUserId(), scope + " group:" + groupB.slug()).get("schema"));

    // Empty values clear a level and the next one shows again.
    attributes.set(user.getUserId(), schema.id(), "");
    attributes.setForClient(code, client.getClientId(), schema.id(), " ");
    assertEquals("public", resolved(client, user.getUserId(), scope).get("schema"));
    assertNull(attributes.setDefault(code, schema.id(), "").defaultValue());
    assertFalse(resolved(client, user.getUserId(), scope).containsKey("schema"));
    assertTrue(auditLog.findAll().stream().anyMatch(a -> "SET_CLIENT_ATTRIBUTE".equals(a.getAction())));
    assertTrue(auditLog.findAll().stream().anyMatch(a -> "SET_ATTRIBUTE_DEFAULT".equals(a.getAction())));
    assertTrue(
        auditLog.findAll().stream()
            .noneMatch(a -> a.getDetails() != null && a.getDetails().contains("client_a")));
  }

  @Test
  void clientValuesOnlyForClientsOfTheAppAndRemovedWithTheClientOrTheAttribute() {
    actAs("superadmin", null);
    var app = newApp();
    var other = newApp();
    String code = app.getCode();
    var def = attributes.create(code, "schema", "Esquema", "STRING");
    var foreignClient = newClient(other);
    assertEquals(404, statusOf(() -> attributes.setForClient(code, foreignClient.getClientId(), def.id(), "x")));
    assertEquals(404, statusOf(() -> attributes.forClient(code, "missing-client")));
    var client = newClient(app);
    assertEquals(400, statusOf(() -> attributes.setForClient(code, client.getClientId(), def.id(), "a\u0007")));
    assertEquals(404, statusOf(() -> attributes.setForClient(code, client.getClientId(), 999_999L, "x")));
    attributes.setForClient(code, client.getClientId(), def.id(), "x");
    appService.deleteClient(client.getClientId());
    assertEquals(0, jdbc.queryForObject("select count(*) from oidc_client_attribute where client_id=?", Integer.class, client.getClientId()));
    var second = newClient(app);
    attributes.setForClient(code, second.getClientId(), def.id(), "y");
    attributes.delete(code, def.id());
    assertEquals(0, jdbc.queryForObject("select count(*) from oidc_client_attribute where def_id=?", Integer.class, def.id()));
  }
}
