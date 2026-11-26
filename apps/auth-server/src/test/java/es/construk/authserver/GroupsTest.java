package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.AdminAttributeService;
import es.construk.authserver.service.AttributeClaims;
import es.construk.authserver.service.AdminRoleService;
import es.construk.authserver.service.EffectiveRoles;
import es.construk.authserver.service.GroupClaims;
import es.construk.authserver.service.GroupService;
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
class GroupsTest {
  @MockitoBean EmailClient mail;
  @Autowired UserRepository users;
  @Autowired AppRepository apps;
  @Autowired RoleRepository roles;
  @Autowired AppAdminUserRepository appAdmins;
  @Autowired AdminAttributeService attributes;
  @Autowired AdminRoleService adminRoles;
  @Autowired GroupService groups;
  @Autowired es.construk.authserver.service.ConfigTransferService configTransfer;
  @Autowired GroupClaims groupClaims;
  @Autowired EffectiveRoles effectiveRoles;
  @Autowired AccountDataService accountData;
  @Autowired JdbcTemplate jdbc;
  @Autowired AuditLogRepository auditLog;

  User newUser() {
    var user = new User();
    user.setUsername("gr-" + UUID.randomUUID());
    user.setPasswordHash("fixture-hash");
    user.setPasswordChangedAt(Instant.now());
    user.setEmail(user.getUsername() + "@example.test");
    return users.save(user);
  }

  App newApp() {
    var app = new App();
    app.setCode("GR" + UUID.randomUUID().toString().substring(0, 8).toUpperCase());
    app.setName("Group test");
    return apps.save(app);
  }

  Role newRole(App app, String name) {
    var role = new Role();
    role.setApp(app);
    role.setName(name);
    return roles.save(role);
  }

  String slug() {
    return "g" + UUID.randomUUID().toString().substring(0, 8);
  }

  void actAs(String role, User user) {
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

  private static void assertAppScopedDetail(GroupService.Detail detail, String appCode) {
    assertTrue(detail.members().isEmpty());
    assertTrue(detail.roles().stream().allMatch(role -> appCode.equals(role.appCode())));
    assertTrue(detail.attributes().stream().allMatch(attribute -> appCode.equals(attribute.appCode())));
  }

  @Test
  void onlyASuperadminCreatesGroupsAndTheSlugIsValidatedAndUnique() {
    actAs("superadmin", newUser());
    String slug = slug();
    assertEquals(400, statusOf(() -> groups.create("Bad Slug", "x")));
    assertEquals(400, statusOf(() -> groups.create(slug, " ")));
    var g = groups.create(slug, "Acme S.L.");
    assertEquals(slug, g.slug());
    assertEquals(409, statusOf(() -> groups.create(slug, "Otra")));
    var renamed = groups.update(g.id(), "Acme", null);
    assertEquals(slug, renamed.slug());
    assertEquals("Acme", renamed.name());
    actAs("admin", newUser());
    assertEquals(403, statusOf(() -> groups.create(slug(), "x")));
    assertEquals(403, statusOf(() -> groups.delete(g.id())));
    assertEquals(403, statusOf(() -> groups.detail(g.id())));
  }

  @Test
  void aGroupAdministratorManagesMembersOfTheirGroupOnly() {
    var boss = newUser();
    var mine = newUser();
    var outsider = newUser();
    actAs("superadmin", newUser());
    var a = groups.create(slug(), "A");
    var b = groups.create(slug(), "B");
    groups.addMember(a.id(), boss.getUsername());
    assertEquals(400, statusOf(() -> groups.setGroupAdmin(a.id(), outsider.getUserId(), true)));
    groups.setGroupAdmin(a.id(), boss.getUserId(), true);

    actAs("admin", boss);
    groups.addMember(a.id(), mine.getUsername());
    assertEquals(2, groups.detail(a.id()).members().size());
    assertEquals(1, groups.list().size());
    assertEquals(403, statusOf(() -> groups.addMember(b.id(), mine.getUsername())));
    assertEquals(403, statusOf(() -> groups.setGroupAdmin(a.id(), mine.getUserId(), true)));
    assertEquals(404, statusOf(() -> groups.addMember(a.id(), "nobody-" + UUID.randomUUID())));
    groups.removeMember(a.id(), mine.getUserId());
    assertEquals(1, groups.detail(a.id()).members().size());
    actAs("superadmin", newUser());
    groups.removeMember(a.id(), boss.getUserId());
    assertTrue(groups.detail(a.id()).members().isEmpty());
    assertTrue(groups.detail(a.id()).members().stream().noneMatch(GroupService.Member::groupAdmin));
  }

  @Test
  void membersInheritTheRolesOfEnabledGroupsButNeverGlobalOnes() {
    actAs("superadmin", newUser());
    var app = newApp();
    var support = newRole(app, "support");
    var global = apps.findByCode("GLOBAL").orElseGet(() -> apps.save(globalApp()));
    newRole(global, "admin-" + UUID.randomUUID().toString().substring(0, 6));
    var user = newUser();
    var g = groups.create(slug(), "Soporte");
    groups.addMember(g.id(), user.getUsername());
    assertEquals(403, statusOf(() -> groups.addRole(g.id(), "GLOBAL", "admin")));
    assertEquals(404, statusOf(() -> groups.addRole(g.id(), app.getCode(), "missing")));
    assertTrue(effectiveRoles.forUser(user.getUserId()).isEmpty());
    groups.addRole(g.id(), app.getCode(), "support");
    var inherited = effectiveRoles.forUser(user.getUserId());
    assertEquals(1, inherited.size());
    assertEquals(support.getId(), inherited.get(0).getRole().getId());
    assertEquals(
        java.util.List.of("ROLE_" + app.getCode() + "_support"),
        es.construk.authserver.service.ApplicationAccessClaims.roles(inherited, app.getCode()));
    assertEquals(409, statusOf(() -> adminRoles.deleteRole(app.getCode(), "support")));
    groups.update(g.id(), null, false);
    assertTrue(effectiveRoles.forUser(user.getUserId()).isEmpty());
    groups.update(g.id(), null, true);
    groups.removeRole(g.id(), app.getCode(), "support");
    assertTrue(effectiveRoles.forUser(user.getUserId()).isEmpty());
  }

  @Test
  void anActiveGroupScopeKeepsOwnRolesAndInheritsOnlyFromThatGroup() {
    actAs("superadmin", newUser());
    var app = newApp();
    var own = newRole(app, "own");
    var fromOne = newRole(app, "uno");
    var fromTwo = newRole(app, "dos");
    var user = newUser();
    jdbc.update("insert into oidc_user_role(user_id, role_id) values (?, ?)", user.getUserId(), own.getId());
    var one = groups.create(slug(), "Uno");
    var two = groups.create(slug(), "Dos");
    groups.addMember(one.id(), user.getUsername());
    groups.addMember(two.id(), user.getUsername());
    groups.addRole(one.id(), app.getCode(), "uno");
    groups.addRole(two.id(), app.getCode(), "dos");

    java.util.function.Function<String, java.util.Set<Long>> ids =
        scope ->
            effectiveRoles.forUser(user.getUserId(), scope).stream()
                .map(r -> r.getRole().getId())
                .collect(java.util.stream.Collectors.toSet());
    var all = java.util.Set.of(own.getId(), fromOne.getId(), fromTwo.getId());
    assertEquals(all, ids.apply(null));
    assertEquals(all, ids.apply("openid attributes"));
    assertEquals(all, effectiveRoles.forUser(user.getUserId()).stream().map(r -> r.getRole().getId()).collect(java.util.stream.Collectors.toSet()));
    assertEquals(java.util.Set.of(own.getId(), fromOne.getId()), ids.apply("openid group:" + one.slug()));
    assertEquals(java.util.Set.of(own.getId(), fromTwo.getId()), ids.apply("group:" + two.slug()));
    assertEquals(all, ids.apply("group:" + one.slug() + " group:" + two.slug()));
    assertEquals(java.util.Set.of(own.getId()), ids.apply("group:ajeno"));
    groups.update(one.id(), null, false);
    assertEquals(java.util.Set.of(own.getId()), ids.apply("group:" + one.slug()));

    var claims =
        new es.construk.authserver.service.ApplicationAccessClaims(
            effectiveRoles, Mockito.mock(es.construk.authserver.jpa.repository.AudienceRepository.class));
    var client = Mockito.mock(Client.class);
    Mockito.when(client.getApp()).thenReturn(app);
    var authz =
        (java.util.Map<?, ?>)
            claims.claims(client, user.getUserId(), "openid group:" + two.slug(), "x").get(es.construk.authserver.service.ApplicationAccessClaims.CLAIM);
    assertEquals(
        java.util.Set.of("ROLE_" + app.getCode() + "_own", "ROLE_" + app.getCode() + "_dos"),
        new java.util.HashSet<>((java.util.List<?>) authz.get("roles")));
  }

  private App globalApp() {
    var app = new App();
    app.setCode("GLOBAL");
    app.setName("Global");
    return app;
  }

  @Test
  void groupAttributesTravelInTheirOwnClaimOnlyWithTheScopeAndOnlyForTheTokenApp() {
    actAs("superadmin", newUser());
    var app = newApp();
    var other = newApp();
    var schema = attributes.create(app.getCode(), "db_schema", "Esquema", "STRING");
    var seats = attributes.create(app.getCode(), "seats", "Puestos", "NUMBER");
    var foreign = attributes.create(other.getCode(), "db_schema", "Esquema", "STRING");
    var user = newUser();
    var g1 = groups.create(slug(), "Uno");
    var g2 = groups.create(slug(), "Dos");
    groups.addMember(g1.id(), user.getUsername());
    groups.addMember(g2.id(), user.getUsername());
    groups.setAttribute(g1.id(), schema.id(), "cliente_uno");
    groups.setAttribute(g1.id(), seats.id(), "5.0");
    groups.setAttribute(g1.id(), foreign.id(), "otra_app");
    groups.setAttribute(g2.id(), schema.id(), "cliente_dos");
    assertEquals(400, statusOf(() -> groups.setAttribute(g1.id(), seats.id(), "many")));
    assertEquals(400, statusOf(() -> groups.setAttribute(g1.id(), seats.id(), "1e1000000000")));
    assertEquals(404, statusOf(() -> groups.setAttribute(g1.id(), 999_999L, "x")));

    var client = Mockito.mock(Client.class);
    Mockito.when(client.getApp()).thenReturn(app);
    assertTrue(groupClaims.claims(client, user.getUserId(), "openid", "x").isEmpty());
    var list =
        (java.util.List<?>) groupClaims.claims(client, user.getUserId(), "openid attributes", "x").get(GroupClaims.CLAIM);
    assertEquals(2, list.size());
    var first = (java.util.Map<?, ?>) list.get(0);
    var second = (java.util.Map<?, ?>) list.get(1);
    var bySlug = new java.util.HashMap<Object, java.util.Map<?, ?>>();
    bySlug.put(first.get("slug"), (java.util.Map<?, ?>) first.get("attributes"));
    bySlug.put(second.get("slug"), (java.util.Map<?, ?>) second.get("attributes"));
    assertEquals("cliente_uno", bySlug.get(g1.slug()).get("db_schema"));
    assertEquals(new java.math.BigDecimal("5"), bySlug.get(g1.slug()).get("seats"));
    assertEquals(1, bySlug.get(g2.slug()).size());
    assertFalse(bySlug.get(g1.slug()).containsValue("otra_app"));

    var onlyG1 =
        (java.util.List<?>)
            groupClaims.claims(client, user.getUserId(), "openid attributes group:" + g1.slug(), "x").get(GroupClaims.CLAIM);
    assertEquals(1, onlyG1.size());
    assertEquals(g1.slug(), ((java.util.Map<?, ?>) onlyG1.get(0)).get("slug"));
    assertTrue(groupClaims.claims(client, user.getUserId(), "openid attributes group:ajeno", "x").isEmpty());
    groups.update(g2.id(), null, false);
    assertEquals(
        1, ((java.util.List<?>) groupClaims.claims(client, user.getUserId(), "openid attributes", "x").get(GroupClaims.CLAIM)).size());
    groups.setAttribute(g1.id(), schema.id(), " ");
    assertNull(groups.detail(g1.id()).attributes().stream().filter(v -> v.defId().equals(schema.id())).findFirst().orElseThrow().value());
    assertTrue(auditLog.findAll().stream().anyMatch(a -> "SET_GROUP_ATTRIBUTE".equals(a.getAction())));
    assertTrue(
        auditLog.findAll().stream()
            .noneMatch(a -> a.getDetails() != null && a.getDetails().contains("cliente_uno")));
  }

  @Test
  void aGroupAdministratorCannotGrantRolesOfAppsTheyDoNotManage() {
    actAs("superadmin", newUser());
    var mine = newApp();
    var other = newApp();
    var mineRole = newRole(mine, "operator");
    var otherRole = newRole(other, "auditor");
    var boss = newUser();
    var link = new AppAdminUser();
    link.setId(new AppAdminUserId(mine.getId(), boss.getUserId()));
    link.setApp(mine);
    link.setUser(boss);
    appAdmins.save(link);
    var g = groups.create(slug(), "G");
    groups.addMember(g.id(), boss.getUsername());
    groups.setGroupAdmin(g.id(), boss.getUserId(), true);
    groups.addRole(g.id(), mine.getCode(), mineRole.getName());
    var first = newUser();
    var second = newUser();

    actAs("admin", boss);
    groups.addMember(g.id(), first.getUsername());
    assertEquals(2, groups.detail(g.id()).members().size());

    actAs("superadmin", newUser());
    groups.addRole(g.id(), other.getCode(), otherRole.getName());

    actAs("admin", boss);
    assertEquals(403, statusOf(() -> groups.addMember(g.id(), second.getUsername())));
    groups.removeMember(g.id(), first.getUserId());
    assertEquals(1, groups.detail(g.id()).members().size());
  }

  @Test
  void appScopedMutationsReturnOnlyGroupDetailsTheCallerCanRead() {
    actAs("superadmin", newUser());
    var mine = newApp();
    var other = newApp();
    var mineRole = newRole(mine, "operator");
    var otherRole = newRole(other, "auditor");
    var myDef = attributes.create(mine.getCode(), "db_schema", "Esquema", "STRING");
    var otherDef = attributes.create(other.getCode(), "db_schema", "Esquema", "STRING");
    var admin = newUser();
    var link = new AppAdminUser();
    link.setId(new AppAdminUserId(mine.getId(), admin.getUserId()));
    link.setApp(mine);
    link.setUser(admin);
    appAdmins.save(link);
    var g = groups.create(slug(), "G");
    var member = newUser();
    groups.addMember(g.id(), member.getUsername());
    groups.setGroupAdmin(g.id(), member.getUserId(), true);
    groups.addRole(g.id(), other.getCode(), otherRole.getName());
    groups.setAttribute(g.id(), otherDef.id(), "other-app-value");

    actAs("admin", admin);
    // An app administrator is not a group administrator, but may set their own app's values.
    assertEquals(403, statusOf(() -> groups.detail(g.id())));
    var addedRole = groups.addRole(g.id(), mine.getCode(), mineRole.getName());
    assertTrue(addedRole.members().isEmpty());
    assertEquals(
        java.util.List.of(new GroupService.RoleRef(mine.getCode(), mineRole.getName())),
        addedRole.roles());
    assertEquals(
        java.util.List.of(mine.getCode()),
        addedRole.attributes().stream().map(GroupService.AttributeValue::appCode).distinct().toList());

    var noOpRemoval = groups.removeRole(g.id(), mine.getCode(), "missing-role");
    assertTrue(noOpRemoval.members().isEmpty());
    assertEquals(
        java.util.List.of(new GroupService.RoleRef(mine.getCode(), mineRole.getName())),
        noOpRemoval.roles());

    var setValue = groups.setAttribute(g.id(), myDef.id(), "x");
    assertTrue(setValue.members().isEmpty());
    assertEquals(
        java.util.List.of(new GroupService.RoleRef(mine.getCode(), mineRole.getName())),
        setValue.roles());
    assertTrue(setValue.attributes().stream().allMatch(v -> v.appCode().equals(mine.getCode())));
    assertEquals(
        "x",
        setValue.attributes().stream()
            .filter(v -> v.defId().equals(myDef.id()))
            .findFirst()
            .orElseThrow()
            .value());

    assertEquals(403, statusOf(() -> groups.setAttribute(g.id(), otherDef.id(), "y")));

    // A caller who also administers the group retains the full response they can read via GET.
    actAs("superadmin", newUser());
    groups.addMember(g.id(), admin.getUsername());
    groups.setGroupAdmin(g.id(), admin.getUserId(), true);
    actAs("admin", admin);
    var groupAdminResponse = groups.removeRole(g.id(), mine.getCode(), "missing-role");
    assertEquals(2, groupAdminResponse.members().size());
    assertTrue(
        groupAdminResponse.roles()
            .contains(new GroupService.RoleRef(other.getCode(), otherRole.getName())));
  }

  @Test
  void appScopedGroupMutationsDoNotReturnMembersOrForeignRoles() {
    actAs("superadmin", newUser());
    var mine = newApp();
    var other = newApp();
    newRole(mine, "own");
    newRole(mine, "write");
    newRole(other, "foreign");
    var myDef = attributes.create(mine.getCode(), "private", "Privado", "STRING");
    var otherDef = attributes.create(other.getCode(), "private", "Privado", "STRING");
    var member = newUser();
    var groupAdmin = newUser();
    var g = groups.create(slug(), "G");
    groups.addMember(g.id(), member.getUsername());
    groups.addMember(g.id(), groupAdmin.getUsername());
    groups.setGroupAdmin(g.id(), groupAdmin.getUserId(), true);
    groups.addRole(g.id(), mine.getCode(), "own");
    groups.addRole(g.id(), other.getCode(), "foreign");
    groups.setAttribute(g.id(), myDef.id(), "my-secret");
    groups.setAttribute(g.id(), otherDef.id(), "foreign-secret");

    var appAdmin = newUser();
    var link = new AppAdminUser();
    link.setId(new AppAdminUserId(mine.getId(), appAdmin.getUserId()));
    link.setApp(mine);
    link.setUser(appAdmin);
    appAdmins.save(link);

    actAs("admin", appAdmin);
    assertEquals(403, statusOf(() -> groups.detail(g.id())));
    var added = groups.addRole(g.id(), mine.getCode(), "write");
    assertAppScopedDetail(added, mine.getCode());
    assertTrue(added.roles().stream().anyMatch(role -> "write".equals(role.name())));

    var removed = groups.removeRole(g.id(), mine.getCode(), "own");
    assertAppScopedDetail(removed, mine.getCode());
    assertFalse(removed.roles().stream().anyMatch(role -> "own".equals(role.name())));

    var updated = groups.setAttribute(g.id(), myDef.id(), "my-updated-secret");
    assertAppScopedDetail(updated, mine.getCode());
    assertEquals(
        "my-updated-secret",
        updated.attributes().stream()
            .filter(attribute -> attribute.defId().equals(myDef.id()))
            .findFirst().orElseThrow().value());

    actAs("admin", groupAdmin);
    var full = groups.detail(g.id());
    assertEquals(2, full.members().size());
    assertTrue(full.roles().stream().anyMatch(role -> other.getCode().equals(role.appCode())));
  }

  @Test
  void deletingAGroupOrAnAttributeCleansUp() {
    actAs("superadmin", newUser());
    var app = newApp();
    var def = attributes.create(app.getCode(), "db_schema", "Esquema", "STRING");
    var user = newUser();
    var g = groups.create(slug(), "G");
    groups.addMember(g.id(), user.getUsername());
    groups.setAttribute(g.id(), def.id(), "s");
    var export = accountData.export(user.getUserId());
    assertEquals(1, ((java.util.List<?>) export.get("grupos")).size());
    attributes.delete(app.getCode(), def.id());
    assertEquals(0, jdbc.queryForObject("select count(*) from oidc_group_attribute where def_id=?", Integer.class, def.id()));
    groups.delete(g.id());
    assertEquals(0, jdbc.queryForObject("select count(*) from oidc_group_member where group_id=?", Integer.class, g.id()));
    assertTrue(groups.list().stream().noneMatch(s -> s.id().equals(g.id())));
  }

  @Test
  void groupsTravelInTheConfigurationWithoutMembersAndImportIsIdempotent() {
    actAs("superadmin", newUser());
    var app = newApp();
    newRole(app, "agent");
    var def = attributes.create(app.getCode(), "db_schema", "Esquema", "STRING");
    String slug = slug();
    var g = groups.create(slug, "Acme");
    groups.addMember(g.id(), newUser().getUsername());
    groups.addRole(g.id(), app.getCode(), "agent");
    groups.setAttribute(g.id(), def.id(), "acme_db");

    var exported = configTransfer.export(null);
    var mine = exported.groups().stream().filter(x -> x.slug().equals(slug)).findFirst().orElseThrow();
    assertEquals(java.util.List.of(app.getCode() + "/agent"), mine.roles());
    assertEquals("acme_db", mine.attributes().get(app.getCode() + "/db_schema"));
    assertTrue(configTransfer.export(app.getCode()).groups().isEmpty());

    groups.delete(g.id());
    var doc = new es.construk.authserver.data.config.ConfigDocument(
        1, Instant.now(), java.util.List.of(), java.util.List.of(mine));
    var dry = configTransfer.importConfig(doc, java.util.Map.of(), false);
    assertTrue(dry.ok());
    assertTrue(groups.list().stream().noneMatch(x -> x.slug().equals(slug)));
    var applied = configTransfer.importConfig(doc, java.util.Map.of(), true);
    assertTrue(applied.acciones().stream().anyMatch(a -> a.tipo().equals("GRUPO") && a.accion().equals("CREAR")));
    var created = groups.list().stream().filter(x -> x.slug().equals(slug)).findFirst().orElseThrow();
    var detail = groups.detail(created.id());
    assertEquals(0, detail.members().size());
    assertEquals(1, detail.roles().size());
    assertEquals("acme_db", detail.attributes().stream().filter(v -> v.appCode().equals(app.getCode()) && v.key().equals("db_schema")).findFirst().orElseThrow().value());
    var again = configTransfer.importConfig(doc, java.util.Map.of(), true);
    assertTrue(again.acciones().stream().anyMatch(a -> a.tipo().equals("GRUPO") && a.accion().equals("SIN_CAMBIOS")));
  }

  @Test
  void onlyASuperadminSetsTheOwnerAppAndItTravelsInTheConfiguration() {
    actAs("superadmin", newUser());
    var app = newApp();
    String slug = slug();
    var g = groups.create(slug, "Propio");
    assertNull(g.ownerApp());
    assertEquals(400, statusOf(() -> groups.setOwner(g.id(), "GLOBAL")));
    assertEquals(404, statusOf(() -> groups.setOwner(g.id(), "NOAPP-" + UUID.randomUUID())));
    assertEquals(app.getCode(), groups.setOwner(g.id(), " " + app.getCode() + " ").ownerApp());
    // Same owner again: no new audit entry.
    long before = auditLog.findAll().stream().filter(l -> "SET_GROUP_OWNER".equals(l.getAction())).count();
    groups.setOwner(g.id(), app.getCode());
    assertEquals(before, auditLog.findAll().stream().filter(l -> "SET_GROUP_OWNER".equals(l.getAction())).count());

    var mine = configTransfer.export(null).groups().stream().filter(x -> x.slug().equals(slug)).findFirst().orElseThrow();
    assertEquals(app.getCode(), mine.ownerApp());
    assertNull(groups.setOwner(g.id(), " ").ownerApp());
    assertNull(groups.setOwner(g.id(), null).ownerApp());
    var doc = new es.construk.authserver.data.config.ConfigDocument(
        1, Instant.now(), java.util.List.of(), java.util.List.of(mine));
    var applied = configTransfer.importConfig(doc, java.util.Map.of(), true);
    assertTrue(applied.ok());
    assertEquals(app.getCode(), groups.detail(g.id()).ownerApp());
    // An absent owner leaves it; a blank one removes it.
    var keep = new es.construk.authserver.data.config.ConfigDocument.GroupConfig(
        slug, mine.name(), mine.enabled(), mine.roles(), mine.attributes());
    configTransfer.importConfig(new es.construk.authserver.data.config.ConfigDocument(
        1, Instant.now(), java.util.List.of(), java.util.List.of(keep)), java.util.Map.of(), true);
    assertEquals(app.getCode(), groups.detail(g.id()).ownerApp());
    var clear = new es.construk.authserver.data.config.ConfigDocument.GroupConfig(
        slug, mine.name(), mine.enabled(), mine.roles(), mine.attributes(), "");
    configTransfer.importConfig(new es.construk.authserver.data.config.ConfigDocument(
        1, Instant.now(), java.util.List.of(), java.util.List.of(clear)), java.util.Map.of(), true);
    assertNull(groups.detail(g.id()).ownerApp());

    actAs("admin", newUser());
    assertEquals(403, statusOf(() -> groups.setOwner(g.id(), app.getCode())));
  }
}
