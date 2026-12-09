package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.OperationalLock;
import es.construk.authserver.jpa.repository.*;
import es.construk.sendmail.EmailClient;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.*;
import org.springframework.test.web.servlet.request.*;
import tools.jackson.databind.ObjectMapper;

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
class ConfigTransferApiTest {
  @MockitoBean EmailClient mail;
  @MockitoBean es.construk.authserver.service.PrivilegedStepUp stepUp;
  @MockitoBean es.construk.authserver.service.BackchannelDestinationPolicy destinationPolicy;
  @Autowired es.construk.authserver.service.AdminAppWebhookService webhookAdmin;
  @Autowired es.construk.authserver.service.AdminAppService adminApps;
  @Autowired MockMvc mvc;
  @Autowired ObjectMapper json;
  @Autowired AppRepository apps;
  @Autowired ClientRepository clients;
  @Autowired KeyRepository signingKeys;
  @Autowired OperationalLockRepository locks;
  @Autowired EmailLoginOverrideRepository emailLoginOverrides;
  @Autowired es.construk.authserver.jpa.repository.EmailMfaOverrideRepository emailMfaOverrides;
  @Autowired es.construk.authserver.service.AdminKeyService signingKeyService;
  @Autowired UserAppStateRepository appStates;
  String code;

  /** The document shipped for the marketplace must stay importable as the format evolves. */
  @Test
  void theOfficialMarketplaceDocumentImportsCleanlyAndIsIdempotent() throws Exception {
    var document =
        json.readTree(
            java.nio.file.Files.readString(
                java.nio.file.Path.of("..", "..", "config", "apps", "marketplace.json")));
    var body = new LinkedHashMap<String, Object>();
    body.put("documento", document);
    body.put(
        "secretos",
        Map.of(
            "marketplace-bff", "marketplace-bff-test-secret-0123456789",
            "marketplace-machine", "marketplace-machine-test-secret-0123456789"));

    var preview =
        json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=false", body));
    assertTrue(preview.get("ok").asBoolean(), preview.toString());
    assertFalse(preview.get("aplicado").asBoolean());
    assertFalse(clients.existsById("marketplace-bff"), "a preview writes nothing");

    var applied = json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body));
    assertTrue(applied.get("ok").asBoolean(), applied.toString());
    var client = clients.findById("marketplace-bff").orElseThrow();
    assertTrue(client.isConfidential());
    assertTrue(client.isRequirePkce());
    assertTrue(client.isFirstParty(), "the official document marks the BFF as first-party (P2.18)");
    var exported =
        json.readTree(call("GET", "/admin/superadmin/config/export?app=MARKETPLACE", null))
            .get("apps")
            .get(0);
    assertEquals("STARGOLD", exported.get("branding").get("title").asString());
    assertEquals(
        "#8a6d1d",
        exported.get("branding").get("color").asString(),
        "the official document uses STARGOLD's gold accent");
    assertTrue(
        exported.get("branding").get("logo").asString().startsWith("data:image/png;base64,"),
        "the official document carries STARGOLD's star icon as a PNG logo");
    assertEquals(
        "Sign in to your marketplace account",
        exported.get("branding").get("texts").get("en").get("message").asString(),
        "the official document carries the English login message (P2.2)");
    assertEquals(
        "#2b230d",
        exported.get("branding").get("palette").get("light").get("band").asString(),
        "the official document carries STARGOLD's light and dark palette");
    assertEquals("#d4a62f", exported.get("branding").get("palette").get("dark").get("accent").asString());
    assertEquals("© 2026 STARGOLD", exported.get("branding").get("footer").asString());
    assertEquals(3, exported.get("roles").size());
    assertEquals("marketplace-api", exported.get("clients").get(0).get("audiences").get(0).asString());
    assertTrue(exported.get("clients").get(0).get("firstParty").asBoolean());
    // The machine client lets the marketplace backend manage its people and roles (08-12-2026).
    var machine = exported.get("clients").get(1);
    assertEquals("marketplace-machine", machine.get("clientId").asString());
    assertEquals("auth-server-machine:MARKETPLACE", machine.get("audiences").get(0).asString());
    var scopes = new java.util.ArrayList<String>();
    machine.get("scopes").forEach(scope -> scopes.add(scope.asString()));
    assertTrue(scopes.containsAll(java.util.List.of("users.write", "users.roles", "roles.write", "users.invite")), scopes.toString());

    // Importing it again changes nothing that matters and still succeeds.
    assertTrue(
        json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body))
            .get("ok")
            .asBoolean());
  }

  /**
   * Residencia AR-3 y AR-5: su documento oficial da de alta la aplicación sin SQL a mano, con el
   * cliente de máquina para altas y bajas (solo client_credentials, sus cinco scopes y la audiencia
   * de máquina), y ese cliente obtiene un token para la API de máquina.
   */
  @Test
  void theOfficialResidenciaDocumentImportsWithItsMachineClient() throws Exception {
    var document =
        json.readTree(
            java.nio.file.Files.readString(
                java.nio.file.Path.of("..", "..", "config", "apps", "residencia.json")));
    var body = new LinkedHashMap<String, Object>();
    body.put("documento", document);
    body.put(
        "secretos",
        Map.of(
            "residencia-gestion", "residencia-local-test-secret-0123456789",
            "residencia-gestion-vps", "residencia-vps-test-secret-0123456789",
            "residencia-gestion-maquina", "residencia-machine-test-secret-0123456789"));
    var applied = json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body));
    assertTrue(applied.get("ok").asBoolean(), applied.toString());

    var exported =
        json.readTree(call("GET", "/admin/superadmin/config/export?app=RESIDENCIA", null))
            .get("apps")
            .get(0);
    assertEquals("Residencia El Buifarán", exported.get("branding").get("title").asString());
    assertTrue(exported.get("branding").get("logo").asString().startsWith("data:image/png;base64,"));
    assertEquals(3, exported.get("clients").size());
    var vps = clients.findById("residencia-gestion-vps").orElseThrow();
    assertEquals(
        "https://residencia.construk.es/logout/connect/back-channel/auth-server",
        vps.getBackchannelLogoutUri());
    var machine = clients.findById("residencia-gestion-maquina").orElseThrow();
    assertTrue(machine.isConfidential());

    var token =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType("application/x-www-form-urlencoded")
                    .header(
                        "Authorization",
                        "Basic "
                            + Base64.getEncoder()
                                .encodeToString(
                                    "residencia-gestion-maquina:residencia-machine-test-secret-0123456789"
                                        .getBytes(java.nio.charset.StandardCharsets.UTF_8)))
                    .param("grant_type", "client_credentials")
                    .param("scope", "users.invite users.read"))
            .andExpect(status().isOk())
            .andReturn();
    String accessToken =
        com.jayway.jsonpath.JsonPath.read(token.getResponse().getContentAsString(), "$.access_token");
    mvc.perform(
            get("/auth-server/provision/apps/RESIDENCIA/invitations")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + accessToken))
        .andExpect(status().isOk());
    // Never a scope it was not given (for instance, groups; 08-12-2026 it gained users.write, users.roles and
    // roles.write to mirror its roles).
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .header(
                    "Authorization",
                    "Basic "
                        + Base64.getEncoder()
                            .encodeToString(
                                "residencia-gestion-maquina:residencia-machine-test-secret-0123456789"
                                    .getBytes(java.nio.charset.StandardCharsets.UTF_8)))
                .param("grant_type", "client_credentials")
                .param("scope", "groups.write"))
        .andExpect(status().isBadRequest());

    // Importing it again succeeds and changes nothing that matters.
    assertTrue(
        json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body))
            .get("ok")
            .asBoolean());
  }

  /**
   * AFORIA AF-1, AF-3, AF-9 y AF-10: su documento oficial da de alta la aplicación sin SQL a mano, con el
   * BFF que AFORIA ya usa (token de acceso JWT con la audiencia {@code AFORIA}), el registro
   * abierto con un rol sin privilegios y un cliente de máquina que da y quita roles e invita, solo
   * en su aplicación.
   */
  @Test
  void theOfficialAforiaDocumentImportsWithItsBffRegistrationAndMachineClient() throws Exception {
    var document =
        json.readTree(
            java.nio.file.Files.readString(
                java.nio.file.Path.of("..", "..", "config", "apps", "aforia.json")));
    var body = new LinkedHashMap<String, Object>();
    body.put("documento", document);
    body.put(
        "secretos",
        Map.of(
            "aforia-bff", "aforia-bff-test-secret-0123456789",
            "aforia-maquina", "aforia-machine-test-secret-0123456789"));
    var preview =
        json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=false", body));
    assertTrue(preview.get("ok").asBoolean(), preview.toString());
    assertTrue(
        preview.toString().contains("REGISTRO_ABIERTO"),
        "the preview warns that importing it opens public sign-up");
    var applied = json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body));
    assertTrue(applied.get("ok").asBoolean(), applied.toString());

    var exported =
        json.readTree(call("GET", "/admin/superadmin/config/export?app=AFORIA", null))
            .get("apps")
            .get(0);
    assertEquals("JWT", exported.get("accessTokenFormat").asString());
    assertEquals(10, exported.get("roles").size());
    // AF-10: privacy and audit consultation without management powers.
    assertTrue(exported.get("roles").toString().contains("\"CUMPLIMIENTO\""), exported.toString());
    assertEquals("AFORIA", exported.get("branding").get("title").asString());
    assertTrue(exported.get("branding").get("logo").asString().startsWith("data:image/png;base64,"));
    assertEquals(
        "Sign in to your account",
        exported.get("branding").get("texts").get("en").get("message").asString());

    // The contract AFORIA already relies on (its S-03 and S-21).
    var bff = clients.findById("aforia-bff").orElseThrow();
    assertTrue(bff.isConfidential());
    assertTrue(bff.isRequirePkce());
    assertTrue(bff.isFirstParty());
    var bffExported = clientOf(exported, "aforia-bff");
    assertEquals("JWT", bffExported.get("accessTokenFormat").asString());
    assertEquals("client_secret_basic", bffExported.get("tokenEndpointAuthMethod").asString());
    assertEquals("[\"authorization_code\"]", bffExported.get("grantTypes").toString());
    assertEquals("[\"email\",\"openid\",\"profile\"]", bffExported.get("scopes").toString());
    assertEquals("[\"AFORIA\"]", bffExported.get("audiences").toString());
    assertTrue(
        bffExported
            .get("redirectUris")
            .toString()
            .contains("\"http://localhost:4200/login/oauth2/code/auth-server\""));
    assertTrue(
        bffExported.get("postLogoutRedirectUris").toString().contains("\"http://localhost:4200/\""));

    // AF-3: open registration with a role that grants nothing inside AFORIA.
    var registration = tree(call("GET", "/admin/apps/AFORIA/self-registration", null));
    assertEquals(true, registration.get("enabled"));
    assertEquals("PUBLICO", registration.get("defaultRole"));

    // AF-9: the machine client only does client_credentials and works on its own application.
    var machineExported = clientOf(exported, "aforia-maquina");
    assertEquals("[\"client_credentials\"]", machineExported.get("grantTypes").toString());
    assertEquals("[\"auth-server-machine:AFORIA\"]", machineExported.get("audiences").toString());
    String rolesToken = machineToken("aforia-maquina", "aforia-machine-test-secret-0123456789", "users.roles users.read");
    mvc.perform(
            get("/auth-server/provision/apps/AFORIA/roles")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + rolesToken))
        .andExpect(status().isOk());
    // Never another application's people or roles.
    mvc.perform(
            get("/auth-server/provision/apps/" + code + "/roles")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + rolesToken))
        .andExpect(status().isForbidden());
    // Never a scope it was not given (groups or redirects; 08-12-2026 it gained users.write and roles.write).
    for (String scope : List.of("groups.write", "clients.redirects"))
      mvc.perform(
              post("/auth-server/token")
                  .contextPath("/auth-server")
                  .contentType("application/x-www-form-urlencoded")
                  .header("Authorization", basic("aforia-maquina", "aforia-machine-test-secret-0123456789"))
                  .param("grant_type", "client_credentials")
                  .param("scope", scope))
          .andExpect(status().isBadRequest());

    // Importing it again succeeds and changes nothing that matters.
    assertTrue(
        json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body))
            .get("ok")
            .asBoolean());
  }

  /**
   * custodia (gestión documental, su Q-11): la aplicación {@code CUSTODIA} con clientes de máquina
   * que reciben un JWT {@code at+jwt} con audiencia {@code CUSTODIA}, scope {@code custodia} y el
   * client_id como sujeto, que es lo que valida custodia; y el cliente de su consola, con login de
   * personas (PKCE) y token de máquina.
   */
  @Test
  void theOfficialCustodiaDocumentImportsWithMachineClientsAndConsole() throws Exception {
    var document =
        json.readTree(
            java.nio.file.Files.readString(
                java.nio.file.Path.of("..", "..", "config", "apps", "custodia.json")));
    var secrets = new LinkedHashMap<String, String>();
    for (String id :
        List.of(
            "custodia-admin",
            "custodia-consola",
            "custodia-humo-a",
            "custodia-humo-b",
            "custodia-residencia"))
      secrets.put(id, id + "-test-secret-0123456789");
    var body = new LinkedHashMap<String, Object>();
    body.put("documento", document);
    body.put("secretos", secrets);
    var preview =
        json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=false", body));
    assertTrue(preview.get("ok").asBoolean(), preview.toString());
    var applied = json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body));
    assertTrue(applied.get("ok").asBoolean(), applied.toString());

    var exported =
        json.readTree(call("GET", "/admin/superadmin/config/export?app=CUSTODIA", null))
            .get("apps")
            .get(0);
    assertEquals("JWT", exported.get("accessTokenFormat").asString());
    assertEquals(5, exported.get("clients").size());
    var console = clients.findById("custodia-consola").orElseThrow();
    assertTrue(console.isConfidential());
    assertTrue(console.isRequirePkce());
    var consoleExported = clientOf(exported, "custodia-consola");
    assertEquals(
        "[\"authorization_code\",\"client_credentials\"]",
        consoleExported.get("grantTypes").toString());
    assertEquals(
        "[\"https://custodia.construk.es/consola/login/oauth2/code/consola\"]",
        consoleExported.get("redirectUris").toString());

    for (String id : List.of("custodia-residencia", "custodia-consola")) {
      var machine = clientOf(exported, id);
      assertEquals("[\"CUSTODIA\"]", machine.get("audiences").toString());
      String token = machineToken(id, id + "-test-secret-0123456789", "custodia");
      String[] parts = token.split("\\.");
      var header = json.readTree(Base64.getUrlDecoder().decode(parts[0]));
      var claims = json.readTree(Base64.getUrlDecoder().decode(parts[1]));
      assertEquals("at+jwt", header.get("typ").asString());
      assertEquals(id, claims.get("sub").asString());
      assertEquals(id, claims.get("client_id").asString());
      assertEquals("custodia", claims.get("scope").asString());
      assertTrue(claims.get("aud").toString().contains("\"CUSTODIA\""), claims.toString());
    }
    // A machine client never gets user scopes or another scope it was not given.
    for (String scope : List.of("openid", "users.read"))
      mvc.perform(
              post("/auth-server/token")
                  .contextPath("/auth-server")
                  .contentType("application/x-www-form-urlencoded")
                  .header(
                      "Authorization",
                      basic("custodia-residencia", "custodia-residencia-test-secret-0123456789"))
                  .param("grant_type", "client_credentials")
                  .param("scope", scope))
          .andExpect(status().isBadRequest());

    assertTrue(
        json.readTree(call("POST", "/admin/superadmin/config/import?aplicar=true", body))
            .get("ok")
            .asBoolean());
  }

  private static tools.jackson.databind.JsonNode clientOf(
      tools.jackson.databind.JsonNode app, String clientId) {
    for (var client : app.get("clients"))
      if (clientId.equals(client.get("clientId").asString())) return client;
    throw new AssertionError("client not exported: " + clientId);
  }

  private static String basic(String clientId, String secret) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString(
                (clientId + ":" + secret).getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  private String machineToken(String clientId, String secret, String scope) throws Exception {
    var token =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType("application/x-www-form-urlencoded")
                    .header("Authorization", basic(clientId, secret))
                    .param("grant_type", "client_credentials")
                    .param("scope", scope))
            .andExpect(status().isOk())
            .andReturn();
    return com.jayway.jsonpath.JsonPath.read(token.getResponse().getContentAsString(), "$.access_token");
  }

  @BeforeEach
  void setup() throws Exception {
    if (!locks.existsById("signing_keys")) locks.save(new OperationalLock("signing_keys"));
    if (signingKeys.count() == 0)
      signingKeyService.create(
          new es.construk.authserver.data.request.KeyCreateRequest("RS256", true, true));
    org.mockito.Mockito.doAnswer(
            invocation -> ((java.util.function.Supplier<?>) invocation.getArgument(1)).get())
        .when(stepUp)
        .execute(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any());
    code = "CT" + UUID.randomUUID().toString().substring(0, 8);
    call("POST", "/admin/superadmin/apps", Map.of("code", code, "name", "Config app"));
    call("POST", "/admin/superadmin/apps/" + code + "/roles", Map.of("name", "reader"));
    long aud =
        json.readTree(
                call(
                    "POST",
                    "/admin/superadmin/apps/" + code + "/audiences",
                    Map.of("aud", code + "-api", "description", "API")))
            .get("id")
            .asLong();
    long policy =
        json.readTree(
                call(
                    "POST",
                    "/admin/superadmin/apps/" + code + "/audiences/" + aud + "/endpoint-policies",
                    Map.of("httpMethod", "GET", "pathPattern", "/api/**", "description", "Leer")))
            .get("id")
            .asLong();
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/endpoint-policies/" + policy + "/roles",
        Map.of("roles", List.of("reader")));
    for (String path : List.of("/fields", "/roles")) {
      long extra =
          json.readTree(
                  call(
                      "POST",
                      "/admin/superadmin/apps/" + code + "/audiences/" + aud + "/endpoint-policies",
                      Map.of("httpMethod", "GET", "pathPattern", path)))
              .get("id")
              .asLong();
      call(
          "PUT",
          "/admin/superadmin/apps/" + code + "/endpoint-policies/" + extra + "/roles",
          Map.of("roles", List.of("reader")));
    }
    call(
        "POST",
        "/admin/apps/" + code + "/clients",
        Map.of(
            "clientId", code + "-spa",
            "confidential", false,
            "requirePkce", true,
            "requireMfa", false,
            "redirectUris", List.of("https://client.test/callback"),
            "scopes", List.of("openid", "profile"),
            "grantTypes", List.of("authorization_code")));
    call(
        "POST",
        "/admin/apps/" + code + "/clients",
        Map.of(
            "clientId", code + "-srv",
            "secret", "a-long-secret-value-123",
            "confidential", true,
            "requirePkce", false,
            "requireMfa", false,
            "scopes", List.of("openid"),
            "grantTypes", List.of("client_credentials")));
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/clients/" + code + "-spa/audiences",
        Map.of("audienceIds", List.of(aud)));
  }

  @Test
  void exportNeverContainsSecretsAndReimportingItChangesNothing() throws Exception {
    String exported = call("GET", "/admin/superadmin/config/export?app=" + code, null);
    assertFalse(exported.contains("a-long-secret-value-123"));
    assertFalse(exported.toLowerCase().contains("secrethash"));
    var doc = json.readTree(exported);
    assertEquals(1, doc.get("formato").asInt());
    assertEquals(1, doc.get("apps").size());
    var app = doc.get("apps").get(0);
    assertEquals(2, app.get("clients").size());
    assertEquals("reader", app.get("audiences").get(0).get("endpoints").get(0).get("roles").get(0).asText());

    var result = json.readTree(importCall(Map.of("documento", doc), false));
    assertTrue(result.get("ok").asBoolean());
    assertFalse(result.get("aplicado").asBoolean());
    for (var action : result.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());
  }

  @Test
  void emailLoginSwitchesTravelInAFullExportAndImportIsIdempotent() throws Exception {
    var doc =
        (tools.jackson.databind.node.ObjectNode)
            json.readTree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var switches = doc.putArray("emailLogin");
    switches.addObject().put("scope", "app").put("code", code).put("enabled", false);
    switches.addObject().put("scope", "client").put("code", code + "-spa").put("enabled", true);

    var plan = json.readTree(importCall(Map.of("documento", doc), false));
    assertTrue(plan.get("ok").asBoolean(), plan.toString());
    long created = 0;
    for (var action : plan.get("acciones"))
      if ("ACCESO_CORREO".equals(action.get("tipo").asText())
          && "CREAR".equals(action.get("accion").asText())) created++;
    assertEquals(2, created, plan.toString());
    assertFalse(emailLoginOverrides.existsById("app:" + code), "a dry run writes nothing");

    assertTrue(json.readTree(importCall(Map.of("documento", doc), true)).get("aplicado").asBoolean());
    assertFalse(emailLoginOverrides.findById("app:" + code).orElseThrow().isEnabled());
    assertTrue(emailLoginOverrides.findById("client:" + code + "-spa").orElseThrow().isEnabled());

    var exported = call("GET", "/admin/superadmin/config/export", null);
    assertTrue(exported.contains("\"scope\":\"app\",\"code\":\"" + code + "\",\"enabled\":false"), exported);

    for (var action : json.readTree(importCall(Map.of("documento", doc), false)).get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    switches.addObject().put("scope", "app").put("code", "NO-EXISTE-" + code).put("enabled", false);
    var rejected = json.readTree(importCall(Map.of("documento", doc), false));
    assertFalse(rejected.get("ok").asBoolean());
    assertTrue(rejected.get("error").asText().contains("Desconocido"));
  }

  @Test
  void sessionProfilesTravelWithOwnValuesAndPreviewDoesNotPersistThem() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    assertNull(doc.get("sessionSecurity"), "a single-app export never overwrites global settings");
    var app = m(l(doc.get("apps")).getFirst());
    app.put("sessionSecurity", Map.of("profile", "HIGH_SECURITY"));
    var client = m(l(app.get("clients")).getFirst());
    String id = (String) client.get("clientId");
    client.put("sessionSecurity", Map.of("appMaxSeconds", 7200, "appIdleSeconds", 600));
    client.put("tokenLifetimesInherited", true);
    var original = clients.findById(id).orElseThrow();
    boolean originallyInherited = original.isTokenLifetimesInherited();
    var preview = tree(importCall(Map.of("documento", doc), false));
    assertEquals(true, preview.get("ok"), preview.toString());
    assertEquals(originallyInherited, clients.findById(id).orElseThrow().isTokenLifetimesInherited());
    var before = tree(call("GET", "/admin/superadmin/session-security/clients/" + id, null));
    assertNull(before.get("ownAppMaxSeconds"));
    assertEquals(true, tree(importCall(Map.of("documento", doc), true)).get("ok"));
    var view = tree(call("GET", "/admin/superadmin/session-security/clients/" + id, null));
    assertEquals(7200, view.get("effectiveAppMaxSeconds"));
    assertEquals(600, view.get("effectiveAppIdleSeconds"));
    assertEquals(43200, view.get("effectiveMaxSeconds"));
    var exported = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var copied = m(l(m(l(exported.get("apps")).getFirst()).get("clients")).getFirst());
    assertEquals(true, copied.get("tokenLifetimesInherited"));
    assertNull(m(copied.get("sessionSecurity")).get("maxSeconds"), "keep SSO inherited");
    assertEquals(7200, m(copied.get("sessionSecurity")).get("appMaxSeconds"));
    var again = tree(importCall(Map.of("documento", exported), true));
    for (Object action : l(again.get("acciones")))
      assertEquals("SIN_CAMBIOS", m(action).get("accion"), action.toString());
    var full = tree(call("GET", "/admin/superadmin/config/export", null));
    assertNotNull(full.get("sessionSecurity"), "only a full export includes global settings");
  }

  @Test
  void mfaPolicyAndSignInMethodsTravelPerScopeAndReimportIsStable() throws Exception {
    String spa = code + "-spa";
    call("PUT", "/admin/superadmin/mfa-policy?scope=app&code=" + code,
        Map.of("methods", Map.of("COORDINATE_CARD", false), "factors", 1));
    call("PUT", "/admin/superadmin/login-methods?scope=client&code=" + spa,
        Map.of("methods", Map.of("EMAIL_CODE", true), "defaultMethod", "EMAIL_CODE"));

    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    assertNull(doc.get("mfaPolicy"), "a single-app export never carries global MFA");
    assertNull(doc.get("mfaRoles"));
    assertNull(doc.get("loginMethods"));
    var app = m(l(doc.get("apps")).getFirst());
    assertEquals(false, m(m(app.get("mfaPolicy")).get("methods")).get("COORDINATE_CARD"));
    assertEquals(1, m(app.get("mfaPolicy")).get("factors"));
    var client = l(app.get("clients")).stream().map(ConfigTransferApiTest::m)
        .filter(c -> spa.equals(c.get("clientId"))).findFirst().orElseThrow();
    assertEquals("EMAIL_CODE", m(client.get("loginMethods")).get("defaultMethod"));
    assertEquals(Map.of(), m(client.get("mfaPolicy")).get("methods"), "nothing set: inherits");

    // Reimporting the export changes nothing and measures nobody.
    var same = tree(importCall(Map.of("documento", doc), true));
    for (Object action : l(same.get("acciones")))
      assertEquals("SIN_CAMBIOS", m(action).get("accion"), action.toString());
    assertEquals(0, m(same.get("mfa")) == null ? 0 : m(same.get("mfa")).get("afectadas"));
    // Hito del 29-11: a document equal to what is in place is not measured at all (no walk over
    // the accounts), so its preview carries no MFA summary; a real change is measured again.
    assertNull(tree(importCall(Map.of("documento", doc), false)).get("mfa"));
    Map<String, Object> changed = tree(json.writeValueAsString(doc));
    m(l(changed.get("apps")).getFirst()).put("mfaPolicy", Map.of("factors", 2));
    assertNotNull(tree(importCall(Map.of("documento", changed), false)).get("mfa"));

    // An empty object restores inheritance; the preview persists nothing.
    app.put("mfaPolicy", Map.of());
    client.put("loginMethods", Map.of());
    var plan = tree(importCall(Map.of("documento", doc), false));
    assertEquals(true, plan.get("ok"), plan.toString());
    assertTrue(l(plan.get("acciones")).contains(Map.of("tipo", "MFA", "clave", "app:" + code, "accion", "ACTUALIZAR")), plan.toString());
    assertTrue(l(plan.get("acciones")).contains(Map.of("tipo", "METODOS_INICIO", "clave", "client:" + spa, "accion", "ACTUALIZAR")), plan.toString());
    assertEquals(1, m(m(tree(call("GET", "/admin/superadmin/mfa-policy?scope=app&code=" + code, null)).get("own"))).get("factors"));
    assertEquals(true, tree(importCall(Map.of("documento", doc), true)).get("aplicado"));
    assertNull(m(tree(call("GET", "/admin/superadmin/mfa-policy?scope=app&code=" + code, null)).get("own")).get("factors"));
    assertNull(m(tree(call("GET", "/admin/superadmin/login-methods?scope=client&code=" + spa, null)).get("own")).get("defaultMethod"));

    // A document from before P2.26 (no MFA policy nor sign-in methods) leaves them as they are.
    call("PUT", "/admin/superadmin/mfa-policy?scope=app&code=" + code, Map.of("minLevel", 2));
    app.remove("mfaPolicy");
    client.remove("loginMethods");
    client.remove("mfaPolicy");
    var older = tree(importCall(Map.of("documento", doc), true));
    assertTrue(
        l(older.get("acciones")).stream()
            .noneMatch(a -> "MFA".equals(m(a).get("tipo")) && ("app:" + code).equals(m(a).get("clave"))),
        older.toString());
    assertEquals(2, m(tree(call("GET", "/admin/superadmin/mfa-policy?scope=app&code=" + code, null)).get("own")).get("minLevel"));
  }

  @Test
  void mfaAndSignInMethodsCopyToANewApplicationWithoutTouchingTheSourceOrOtherApps() throws Exception {
    String spa = code + "-spa";
    // A client with the older fixed method, then tightened in the MFA view of its application.
    call("PUT", "/admin/superadmin/mfa-policy?scope=app&code=" + code,
        Map.of("requireMfa", true, "minLevel", 2, "factors", 1));
    call("PUT", "/admin/superadmin/mfa-policy?scope=client&code=" + spa,
        Map.of("methods", Map.of("TOTP", true, "COORDINATE_CARD", false)));
    call("PUT", "/admin/superadmin/login-methods?scope=app&code=" + code,
        Map.of("methods", Map.of("PASSKEY", false)));
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var app = m(l(doc.get("apps")).getFirst());
    var client = l(app.get("clients")).stream().map(ConfigTransferApiTest::m)
        .filter(c -> spa.equals(c.get("clientId"))).findFirst().orElseThrow();
    String newCode = code + "MFA", newId = newCode + "-web";
    app.put("code", newCode);
    app.put("audiences", List.of());
    app.put("clients", List.of(client));
    client.put("clientId", newId);
    client.put("audiences", List.of());

    assertEquals(true, tree(importCall(Map.of("documento", doc), false)).get("ok"));
    assertTrue(apps.findByCode(newCode).isEmpty(), "a dry run writes nothing");
    assertEquals(true, tree(importCall(Map.of("documento", doc), true)).get("aplicado"));

    var copied = tree(call("GET", "/admin/superadmin/mfa-policy?scope=client&code=" + newId, null));
    assertEquals(true, m(copied.get("effective")).get("requireMfa"));
    assertEquals("APP", m(copied.get("effective")).get("requireSource"), "inherited, not flattened");
    assertEquals(2, m(copied.get("effective")).get("minLevel"));
    assertNull(m(copied.get("own")).get("minLevel"));
    assertEquals(false, m(m(copied.get("own")).get("methods")).get("COORDINATE_CARD"));
    var login = tree(call("GET", "/admin/superadmin/login-methods?scope=app&code=" + newCode, null));
    assertEquals(false, m(m(login.get("own")).get("methods")).get("PASSKEY"));
    var loginClient = tree(call("GET", "/admin/superadmin/login-methods?scope=client&code=" + newId, null));
    assertEquals(Map.of(), m(loginClient.get("own")).get("methods"), "the client keeps inheriting");

    // The copy exports what was imported and importing it again changes nothing.
    var exported = m(l(tree(call("GET", "/admin/superadmin/config/export?app=" + newCode, null)).get("apps")).getFirst());
    assertEquals(app.get("mfaPolicy"), exported.get("mfaPolicy"));
    assertEquals(app.get("loginMethods"), exported.get("loginMethods"));
    assertEquals(client.get("mfaPolicy"), m(l(exported.get("clients")).getFirst()).get("mfaPolicy"));
    var again = tree(importCall(Map.of("documento", doc), true));
    for (Object action : l(again.get("acciones")))
      assertEquals("SIN_CAMBIOS", m(action).get("accion"), action.toString());

    // A document of one application cannot reach a client of another one.
    client.put("clientId", spa);
    var foreign = tree(importCall(Map.of("documento", doc), false));
    assertEquals(false, foreign.get("ok"));
    assertTrue(((String) foreign.get("error")).contains("pertenece a otra aplicación"), foreign.toString());
  }

  @Test
  void applicationsAreImportedInCodeOrderWhateverTheDocumentOrder() throws Exception {
    // Two imports of the same apps take their per-app locks in one sequence (P2.28).
    String later = code + "zz", earlier = code + "aa";
    Map<String, Object> doc =
        Map.of(
            "formato", 1,
            "apps", List.of(Map.of("code", later, "name", "Z"), Map.of("code", earlier, "name", "A")));
    var result = tree(importCall(Map.of("documento", doc), false));
    assertEquals(true, result.get("ok"), result.toString());
    List<Object> appActions =
        l(result.get("acciones")).stream()
            .map(ConfigTransferApiTest::m)
            .filter(a -> "APP".equals(a.get("tipo")))
            .map(a -> a.get("clave"))
            .toList();
    assertEquals(List.of(earlier, later), appActions);
  }

  @Test
  void clientsAndGroupsAreAlsoPlannedInCodeOrder() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> app = m(l(doc.get("apps")).getFirst());
    List<Object> clients = new ArrayList<>(l(app.get("clients")));
    assertTrue(clients.size() > 1, "the fixture app has several clients");
    java.util.Collections.reverse(clients);
    app.put("clients", clients);
    doc.put(
        "groups",
        List.of(
            Map.of("slug", code.toLowerCase() + "-zz", "name", "Z", "enabled", true),
            Map.of("slug", code.toLowerCase() + "-aa", "name", "A", "enabled", true)));
    var result = tree(importCall(Map.of("documento", doc), false));
    assertEquals(true, result.get("ok"), result.toString());
    List<String> clientKeys = keys(result, "CLIENTE");
    assertEquals(clientKeys.stream().sorted().toList(), clientKeys);
    assertEquals(List.of(code.toLowerCase() + "-aa", code.toLowerCase() + "-zz"), keys(result, "GRUPO"));
  }

  private static List<String> keys(Map<String, Object> result, String type) {
    return l(result.get("acciones")).stream()
        .map(ConfigTransferApiTest::m)
        .filter(a -> type.equals(a.get("tipo")))
        .map(a -> (String) a.get("clave"))
        .toList();
  }

  @Test
  void aFullExportCarriesGlobalMfaRolesAndSignInMethods() throws Exception {
    Map<String, Object> full = tree(call("GET", "/admin/superadmin/config/export", null));
    assertNotNull(full.get("mfaPolicy"));
    assertNotNull(full.get("loginMethods"));
    assertEquals(Set.of("admin", "app-admin", "superadmin"), m(full.get("mfaRoles")).keySet());
    // The current role settings import as they are; an unknown role invalidates the document.
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    doc.put("mfaRoles", full.get("mfaRoles"));
    var plan = tree(importCall(Map.of("documento", doc), false));
    assertEquals(true, plan.get("ok"), plan.toString());
    for (Object action : l(plan.get("acciones")))
      if ("MFA".equals(m(action).get("tipo")))
        assertEquals("SIN_CAMBIOS", m(action).get("accion"), action.toString());
    doc.put("mfaRoles", Map.of("owner", Map.of()));
    var bad = tree(importCall(Map.of("documento", doc), false));
    assertEquals(false, bad.get("ok"));
    assertTrue(((String) bad.get("error")).contains("Rol de MFA desconocido"), bad.toString());
  }

  @Test
  void aProviderMissingInTheDestinationIsNamedAndSwitchingItOffIsHarmless() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var client = m(l(m(l(doc.get("apps")).getFirst()).get("clients")).getFirst());
    client.put("loginMethods", Map.of("methods", Map.of("IDP:no-existe", true)));
    var bad = tree(importCall(Map.of("documento", doc), false));
    assertEquals(false, bad.get("ok"));
    assertTrue(((String) bad.get("error")).contains("no-existe no existe en este entorno"), bad.toString());
    client.put("loginMethods", Map.of("methods", Map.of("IDP:no-existe", false)));
    assertEquals(true, tree(importCall(Map.of("documento", doc), false)).get("ok"));
    client.put("loginMethods", Map.of("defaultMethod", "IDP:no-existe"));
    var noDefault = tree(importCall(Map.of("documento", doc), false));
    assertEquals(false, noDefault.get("ok"));
    assertTrue(((String) noDefault.get("error")).contains("método por defecto"), noDefault.toString());
  }

  @Test
  void anImportThatLeavesAccountsWithoutAWayInIsShownAndNeedsTheirNumber() throws Exception {
    String spa = code + "-spa";
    String user =
        json.readTree(
                call("POST", "/admin/users",
                    Map.of("username", code.toLowerCase(Locale.ROOT) + "-mail",
                        "email", code.toLowerCase(Locale.ROOT) + "@example.test",
                        "requireMfa", false, "tempPassword", "Integration123!")))
            .get("userId")
            .asText();
    long appId = apps.findByCode(code).orElseThrow().getId();
    appStates.save(
        es.construk.authserver.jpa.entity.UserAppState.builder()
            .id(new es.construk.authserver.jpa.entity.UserAppKey(user, appId))
            .build());
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var client = l(m(l(doc.get("apps")).getFirst()).get("clients")).stream()
        .map(ConfigTransferApiTest::m).filter(c -> spa.equals(c.get("clientId"))).findFirst().orElseThrow();
    // Only the mailed code is set up: requiring MFA without it leaves the account out.
    client.put("mfaPolicy", Map.of("requireMfa", true, "methods", Map.of("EMAIL_CODE", false)));

    var plan = tree(importCall(Map.of("documento", doc), false));
    assertEquals(true, plan.get("ok"), plan.toString());
    assertEquals(1, m(plan.get("mfa")).get("afectadas"));
    assertEquals(List.of(code.toLowerCase(Locale.ROOT) + "-mail"), m(plan.get("mfa")).get("cuentas"));
    assertFalse(plan.toString().contains("@example.test"), "never e-mail addresses");

    var refused =
        mvc.perform(post("/admin/superadmin/config/import?aplicar=true&aceptarAfectadas=0")
                .with(identity("superadmin")).contentType("application/json")
                .content(json.writeValueAsString(Map.of("documento", doc))))
            .andExpect(status().isConflict()).andReturn().getResponse().getContentAsString();
    assertEquals("mfa_policy_affects_accounts", tree(refused).get("error"));
    assertEquals(1, m(tree(refused).get("mfa")).get("afectadas"));
    assertEquals(false, clients.findById(spa).orElseThrow().isRequireMfa(), "nothing was imported");
    assertEquals(409, importStatus(Map.of("documento", doc), true), "without acceptance either");
    String huella = (String) m(plan.get("mfa")).get("huella");
    assertNotNull(huella);
    var otherSet =
        mvc.perform(post("/admin/superadmin/config/import?aplicar=true&aceptarAfectadas=1&huellaAfectadas=00")
                .with(identity("superadmin")).contentType("application/json")
                .content(json.writeValueAsString(Map.of("documento", doc))))
            .andExpect(status().isConflict()).andReturn().getResponse().getContentAsString();
    assertEquals("mfa_policy_affected_changed", tree(otherSet).get("error"));

    var applied = tree(call("POST",
        "/admin/superadmin/config/import?aplicar=true&aceptarAfectadas=1&huellaAfectadas=" + huella,
        Map.of("documento", doc)));
    assertEquals(true, applied.get("aplicado"));
    assertEquals(true, clients.findById(spa).orElseThrow().isRequireMfa());
  }

  @Test
  void importingLegacyClientSessionSettingsKeepsAllThreeTokenDurations() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var app = m(l(doc.get("apps")).getFirst());
    var client = m(l(app.get("clients")).getFirst());
    String id = (String) client.get("clientId");
    client.put("tokenLifetimesInherited", false);
    client.put("accessTokenTtl", 600);
    client.put("idTokenTtl", 900);
    client.put("refreshTokenTtl", 86400);
    client.put("sessionSecurity", Map.of("maxSeconds", 43200, "idleSeconds", 900));
    assertEquals(true, tree(importCall(Map.of("documento", doc), true)).get("ok"));
    var legacy = clients.findById(id).orElseThrow();
    assertFalse(legacy.isTokenLifetimesInherited());
    assertEquals(600, legacy.getAccessTokenTtl());
    assertEquals(900, legacy.getIdTokenTtl());
    assertEquals(86400, legacy.getRefreshTokenTtl());
    var copied = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var again = tree(importCall(Map.of("documento", copied), true));
    for (Object action : l(again.get("acciones")))
      assertEquals("SIN_CAMBIOS", m(action).get("accion"), action.toString());
  }

  @Test
  void aProfiledClientCanBeCopiedToANewApplicationWithoutFreezingItsLegacyTtls() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var app = m(l(doc.get("apps")).getFirst());
    var client = m(l(app.get("clients")).getFirst());
    String newCode = code + "PROFILE", newId = newCode + "-web";
    app.put("code", newCode);
    app.put("audiences", List.of());
    app.put("clients", List.of(client));
    app.put("sessionSecurity", Map.of("profile", "HIGH_SECURITY"));
    client.put("clientId", newId);
    client.put("audiences", List.of());
    client.put("tokenLifetimesInherited", true);
    client.put("accessTokenTtl", 86400);
    client.put("sessionSecurity", Map.of("appMaxSeconds", 7200, "appIdleSeconds", 600));
    assertEquals(true, tree(importCall(Map.of("documento", doc), false)).get("ok"));
    assertTrue(apps.findByCode(newCode).isEmpty());
    assertEquals(true, tree(importCall(Map.of("documento", doc), true)).get("ok"));
    assertTrue(clients.findById(newId).orElseThrow().isTokenLifetimesInherited());
    var view = tree(call("GET", "/admin/superadmin/session-security/clients/" + newId, null));
    assertEquals(300, view.get("effectiveAccessSeconds"));
    assertEquals(7200, view.get("effectiveAppMaxSeconds"));
    assertEquals(43200, view.get("effectiveMaxSeconds"));
    var again = tree(importCall(Map.of("documento", doc), true));
    for (Object action : l(again.get("acciones")))
      assertEquals("SIN_CAMBIOS", m(action).get("accion"), action.toString());
    var source = tree(call("GET", "/admin/superadmin/session-security/apps/" + code, null));
    assertNull(source.get("ownMaxSeconds"));
  }

  @Test
  void invalidSessionSettingsRollBackTheEntireImportAndAnEmptyObjectRestoresInheritance() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var app = m(l(doc.get("apps")).getFirst());
    app.put("name", "Must roll back");
    app.put("sessionSecurity", Map.of("maxSeconds", 100, "idleSeconds", 200));
    assertEquals(false, tree(importCall(Map.of("documento", doc), false)).get("ok"));
    assertEquals(400, importStatus(Map.of("documento", doc), true));
    assertEquals("Config app", apps.findByCode(code).orElseThrow().getName());
    app.put("sessionSecurity", Map.of("profile", "HIGH_SECURITY"));
    assertEquals(true, tree(importCall(Map.of("documento", doc), true)).get("ok"));
    app.put("sessionSecurity", Map.of());
    assertEquals(true, tree(importCall(Map.of("documento", doc), true)).get("ok"));
    var view = tree(call("GET", "/admin/superadmin/session-security/apps/" + code, null));
    assertNull(view.get("ownMaxSeconds"));
    assertEquals("GLOBAL", view.get("maxSource"));
  }

  @Test
  void sessionImportRejectsClientIdsOwnedByAnotherApplication() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var app = m(l(doc.get("apps")).getFirst());
    app.put("code", code + "COPY");
    var client = m(l(app.get("clients")).getFirst());
    client.put("sessionSecurity", Map.of("profile", "REMEMBER_ME"));
    assertEquals(false, tree(importCall(Map.of("documento", doc), false)).get("ok"));
    assertEquals(409, importStatus(Map.of("documento", doc), true));
    assertTrue(apps.findByCode(code + "COPY").isEmpty());
  }

  @Test
  void dryRunChangesNothingAndApplyCreatesACopyOfTheApp() throws Exception {
    var doc = (tools.jackson.databind.node.ObjectNode) json.readTree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    String copy = code + "X";
    String text = json.writeValueAsString(doc).replace(code, copy);
    var copied = json.readTree(text);

    var withoutSecret = json.readTree(importCall(Map.of("documento", copied), false));
    assertFalse(withoutSecret.get("ok").asBoolean(), "a confidential client needs its secret");
    assertTrue(withoutSecret.get("error").asText().contains("secreto"));
    assertTrue(apps.findByCode(copy).isEmpty());

    Map<String, Object> body = Map.of("documento", copied, "secretos", Map.of(copy + "-srv", "another-long-secret-456"));
    var plan = json.readTree(importCall(body, false));
    assertTrue(plan.get("ok").asBoolean(), plan.toString());
    assertTrue(apps.findByCode(copy).isEmpty(), "a dry run writes nothing");
    assertTrue(clients.findById(copy + "-spa").isEmpty());

    var applied = json.readTree(importCall(body, true));
    assertTrue(applied.get("aplicado").asBoolean());
    assertTrue(apps.findByCode(copy).isPresent());
    assertTrue(clients.findById(copy + "-srv").isPresent());
    assertNotNull(clients.findById(copy + "-srv").orElseThrow().getClientSecretHash());

    var again = json.readTree(importCall(body, false));
    for (var action : again.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());
  }

  @Test
  void importUpdatesButNeverDeletes() throws Exception {
    var doc = json.readTree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    String text =
        json.writeValueAsString(doc)
            .replace("\"roles\":[\"reader\"],\"audiences\"", "\"roles\":[\"writer\"],\"audiences\"")
            .replace("\"scopes\":[\"openid\",\"profile\"]", "\"scopes\":[\"openid\"]");
    var changed = json.readTree(text);
    var result = json.readTree(importCall(Map.of("documento", changed), true));
    assertTrue(result.get("ok").asBoolean());

    var after = json.readTree(call("GET", "/admin/superadmin/config/export?app=" + code, null)).get("apps").get(0);
    var roles = new ArrayList<String>();
    after.get("roles").forEach(r -> roles.add(r.asText()));
    assertEquals(List.of("reader", "writer"), roles, "the missing role is kept, the new one is added");
    for (var client : after.get("clients"))
      if (client.get("clientId").asText().endsWith("-spa"))
        assertEquals(1, client.get("scopes").size());
  }

  @Test
  void importUpdatesEveryKindOfItem() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> app = m(l(doc.get("apps")).get(0));
    app.put("name", "Renamed");
    app.put("description", "  ");
    app.put("accessTokenFormat", "JWT");
    l(app.get("roles")).add("writer");
    Map<String, Object> audience = m(l(app.get("audiences")).get(0));
    audience.put("description", "API v2");
    l(app.get("roles")).add("  ");
    for (Object o : l(audience.get("endpoints"))) {
      Map<String, Object> ep = m(o);
      String path = ep.get("pathPattern").toString();
      if (path.equals("/api/**")) {
        ep.put("description", "Leer todo");
        ep.put("enabled", false);
        ep.put("roles", List.of("reader", "writer"));
      } else if (path.equals("/fields")) {
        ep.put("description", "Solo campos");
      } else if (path.equals("/roles")) {
        ep.put("roles", List.of("reader", "writer"));
      }
    }
    l(audience.get("endpoints"))
        .add(Map.of("httpMethod", "post", "pathPattern", "/other", "enabled", true));
    l(audience.get("endpoints"))
        .add(Map.of("httpMethod", "PUT", "pathPattern", "/roles", "enabled", true, "roles", List.of("writer")));
    for (Object c : l(app.get("clients")))
      if (m(c).get("clientId").toString().endsWith("-spa")) m(c).put("audiences", List.of());

    var result = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : result.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.containsAll(
        List.of(
            "APP:ACTUALIZAR",
            "AUDIENCIA:ACTUALIZAR",
            "ENDPOINT:ACTUALIZAR",
            "ENDPOINT:CREAR",
            "CLIENTE_AUDIENCIAS:ACTUALIZAR",
            "ROL:CREAR",
            "ROL:SIN_CAMBIOS")),
        done.toString());

    Map<String, Object> after = m(l(tree(call("GET", "/admin/superadmin/config/export?app=" + code, null)).get("apps")).get(0));
    assertEquals("Renamed", after.get("name"));
    assertNull(after.get("description"));
    assertEquals("JWT", after.get("accessTokenFormat"));
    Map<String, Object> afterAudience = m(l(after.get("audiences")).get(0));
    assertEquals("API v2", afterAudience.get("description"));
    assertEquals(5, l(afterAudience.get("endpoints")).size());
    for (Object c : l(after.get("clients")))
      if (m(c).get("clientId").toString().endsWith("-spa"))
        assertTrue(l(m(c).get("audiences")).isEmpty());

    var again = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : again.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());
  }

  @Test
  void attributesTravelWithTheirDefaultAndClientValues() throws Exception {
    var plain = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    assertNull(m(l(plain.get("apps")).get(0)).get("attributes"), "an app without attributes exports none");

    long schema =
        json.readTree(
                call(
                    "POST",
                    "/admin/apps/" + code + "/attributes",
                    Map.of("key", "schema", "label", "Esquema", "type", "STRING")))
            .get("id")
            .asLong();
    call("PUT", "/admin/apps/" + code + "/attributes/" + schema + "/default", Map.of("value", "public"));
    call(
        "PUT",
        "/admin/apps/" + code + "/clients/" + code + "-spa/attributes/" + schema,
        Map.of("value", "spa_schema"));
    var forClient =
        json.readTree(call("GET", "/admin/apps/" + code + "/clients/" + code + "-spa/attributes", null));
    assertEquals("spa_schema", forClient.get(0).get("value").asText());

    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> attr = m(l(m(l(doc.get("apps")).get(0)).get("attributes")).get(0));
    assertEquals("schema", attr.get("key"));
    assertEquals("public", attr.get("defaultValue"));
    assertEquals("spa_schema", m(attr.get("clients")).get(code + "-spa"));

    var same = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    attr.put("defaultValue", "shared");
    m(attr.get("clients")).put(code + "-srv", "srv_schema");
    var attrs = l(m(l(doc.get("apps")).get(0)).get("attributes"));
    attrs.add(new HashMap<>(Map.of("key", "quota", "label", "Cuota", "type", "NUMBER", "defaultValue", "5")));
    var applied = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : applied.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("clave").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("ATRIBUTO:" + code + "/schema:ACTUALIZAR"), done.toString());
    assertTrue(done.contains("ATRIBUTO:" + code + "/quota:CREAR"), done.toString());
    var after = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var exported = l(m(l(after.get("apps")).get(0)).get("attributes"));
    assertEquals(2, exported.size());
    var schemaAfter = m(exported.stream().filter(a -> "schema".equals(m(a).get("key"))).findFirst().orElseThrow());
    assertEquals("shared", schemaAfter.get("defaultValue"));
    assertEquals("srv_schema", m(schemaAfter.get("clients")).get(code + "-srv"));

    m(attrs.get(1)).put("type", "BOOLEAN");
    var bad = json.readTree(importCall(Map.of("documento", doc), false));
    assertFalse(bad.get("ok").asBoolean(), "the type of an existing attribute cannot change");
  }

  @Test
  void brandingTravelsWithTheAppAndOnlyWhenPresent() throws Exception {
    var plain = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    assertNull(m(l(plain.get("apps")).get(0)).get("branding"), "an app without branding exports none");

    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/branding",
        Map.of("title", "Mi marca", "color", "#112233", "message", "Hola"));
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> app = m(l(doc.get("apps")).get(0));
    assertEquals("Mi marca", m(app.get("branding")).get("title"));

    var same = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    m(app.get("branding")).put("title", "Otra marca");
    var applied = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : applied.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("MARCA:ACTUALIZAR"), done.toString());
    assertEquals("Otra marca", apps.findByCode(code).orElseThrow().getBrandingTitle());

    m(app.get("branding")).put("lang", "en");
    var langOnly = json.readTree(importCall(Map.of("documento", doc), true));
    var langDone = new HashSet<String>();
    for (var action : langOnly.get("acciones"))
      langDone.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(langDone.contains("MARCA:ACTUALIZAR"), langDone.toString());
    assertEquals("en", apps.findByCode(code).orElseThrow().getBrandingLang());
    m(app.get("branding")).remove("lang");

    app.remove("branding");
    json.readTree(importCall(Map.of("documento", doc), true));
    assertEquals("Otra marca", apps.findByCode(code).orElseThrow().getBrandingTitle(), "absent means unchanged");

    app.put("branding", new HashMap<>(Map.of("color", "rojo")));
    var bad = json.readTree(importCall(Map.of("documento", doc), false));
    assertFalse(bad.get("ok").asBoolean(), "invalid branding is rejected by the dry run");
  }

  @Test
  void perLanguageBrandingTextsTravelAndOlderDocumentsKeepThem() throws Exception {
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/branding",
        Map.of("title", "Tienda", "texts", Map.of("en", Map.of("title", "Shop", "message", "Sign in"))));
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> branding = m(m(l(doc.get("apps")).get(0)).get("branding"));
    assertEquals(Map.of("en", Map.of("title", "Shop", "message", "Sign in")), branding.get("texts"));

    var same = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    // A document written before per-language texts existed leaves them as they are.
    branding.remove("texts");
    var older = json.readTree(importCall(Map.of("documento", doc), true));
    for (var action : older.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());
    assertEquals("Shop", apps.findByCode(code).orElseThrow().getBrandingTitleEn());

    // Changing one language is an update; an empty map clears them.
    branding.put("texts", Map.of("es", Map.of("message", "Entra")));
    var changed = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : changed.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("MARCA:ACTUALIZAR"), done.toString());
    var app = apps.findByCode(code).orElseThrow();
    assertNull(app.getBrandingTitleEn());
    assertEquals("Entra", app.getBrandingMessageEs());
    branding.put("texts", Map.of());
    json.readTree(importCall(Map.of("documento", doc), true));
    assertNull(apps.findByCode(code).orElseThrow().getBrandingMessageEs());

    branding.put("texts", Map.of("fr", Map.of("title", "Boutique")));
    var bad = json.readTree(importCall(Map.of("documento", doc), false));
    assertFalse(bad.get("ok").asBoolean(), "an unsupported language is rejected by the dry run");
  }

  @Test
  void brandingPaletteAndFooterTravelAndOlderDocumentsKeepThem() throws Exception {
    call(
        "PUT",
        "/admin/superadmin/apps/" + code + "/branding",
        Map.of(
            "title", "Tienda",
            "palette", Map.of("light", Map.of("band", "#2b230d"), "dark", Map.of("accent", "#d4a62f")),
            "footer", "© 2026 Tienda"));
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> branding = m(m(l(doc.get("apps")).get(0)).get("branding"));
    assertEquals(
        Map.of("light", Map.of("band", "#2b230d"), "dark", Map.of("accent", "#d4a62f")),
        branding.get("palette"));
    assertEquals("© 2026 Tienda", branding.get("footer"));

    var same = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    // A document written before the palette and the footer existed leaves them as they are.
    branding.remove("palette");
    branding.remove("footer");
    var older = json.readTree(importCall(Map.of("documento", doc), true));
    for (var action : older.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());
    var app = apps.findByCode(code).orElseThrow();
    assertEquals("© 2026 Tienda", app.getBrandingFooter());
    assertNotNull(app.getBrandingPalette());

    // A changed colour is an update; an empty palette and footer clear them.
    branding.put("palette", Map.of("light", Map.of("band", "#000000")));
    var changed = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : changed.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("MARCA:ACTUALIZAR"), done.toString());
    branding.put("palette", Map.of());
    branding.put("footer", "");
    json.readTree(importCall(Map.of("documento", doc), true));
    app = apps.findByCode(code).orElseThrow();
    assertNull(app.getBrandingPalette());
    assertNull(app.getBrandingFooter());

    branding.put("palette", Map.of("light", Map.of("text", "#000000")));
    var bad = json.readTree(importCall(Map.of("documento", doc), false));
    assertFalse(bad.get("ok").asBoolean(), "an unknown palette colour is rejected by the dry run");
  }

  @Test
  void noAppCanCreateOrRenameAnAudienceIntoAnotherAppsMachineAudience() throws Exception {
    String path = "/admin/superadmin/apps/" + code + "/audiences";
    for (String aud :
        new String[] {
          "auth-server-machine:OTHER",
          "AUTH-SERVER-MACHINE:" + code + "X",
          // P2.27: the account API audience is reserved the same way.
          "auth-server-account:OTHER",
          "Auth-Server-Account:" + code + "X"
        }) {
      var request =
          post(path)
              .with(identity("superadmin"))
              .contentType("application/json")
              .content(json.writeValueAsString(Map.of("aud", aud)));
      mvc.perform(request).andExpect(status().isUnprocessableEntity());
    }
    long own =
        json.readTree(call("POST", path, Map.of("aud", "auth-server-machine:" + code))).get("id").asLong();
    assertTrue(
        json.readTree(call("POST", path, Map.of("aud", "auth-server-account:" + code))).get("id").asLong()
            > 0);
    long plain = json.readTree(call("POST", path, Map.of("aud", code + "-other"))).get("id").asLong();
    mvc.perform(
            put(path + "/" + plain)
                .with(identity("superadmin"))
                .contentType("application/json")
                .content(json.writeValueAsString(Map.of("aud", "auth-server-machine:OTHER"))))
        .andExpect(status().isUnprocessableEntity());
    assertTrue(own > 0);
  }

  @Test
  void theFirstPartyMarkTravelsOnlyForConfidentialClientsAndAbsentMeansUnchanged() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> app = m(l(doc.get("apps")).get(0));
    Map<String, Object> confidential = null;
    for (Object c : l(app.get("clients"))) {
      var client = m(c);
      if (Boolean.TRUE.equals(client.get("confidential"))) {
        assertEquals(false, client.get("firstParty"));
        confidential = client;
      } else {
        assertNull(client.get("firstParty"), "a public client never carries the mark");
      }
    }
    assertNotNull(confidential);
    String clientId = (String) confidential.get("clientId");
    confidential.put("firstParty", true);
    var applied = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : applied.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("CLIENTE_PROPIO:ACTUALIZAR"), done.toString());
    assertTrue(clients.findById(clientId).orElseThrow().isFirstParty());

    confidential.remove("firstParty");
    var same = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());
    json.readTree(importCall(Map.of("documento", doc), true));
    assertTrue(clients.findById(clientId).orElseThrow().isFirstParty(), "absent means unchanged");

    for (Object c : l(app.get("clients")))
      if (!Boolean.TRUE.equals(m(c).get("confidential"))) m(c).put("firstParty", true);
    var bad = json.readTree(importCall(Map.of("documento", doc), false));
    assertFalse(bad.get("ok").asBoolean(), "a public client cannot be first-party");
    String reason = bad.get("error").asText();
    assertTrue(reason.contains("firstParty") && reason.contains("público"), reason);
    assertTrue(
        l(app.get("clients")).stream()
            .filter(c -> !Boolean.TRUE.equals(m(c).get("confidential")))
            .anyMatch(c -> reason.contains((String) m(c).get("clientId"))),
        "the error names the client: " + reason);
  }

  /** P2.21: a hand-edited document says what is wrong instead of "Aplicación no encontrada". */
  @Test
  void theAdministrationAppRefusesAWebhookOrOpenRegistrationWithAClearError() throws Exception {
    for (var extra :
        List.of(
            Map.entry("webhook", Map.of("enabled", false, "url", "https://hooks.example.test/in")),
            Map.entry("selfRegistration", Map.of("enabled", false)))) {
      Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
      Map<String, Object> global = new java.util.LinkedHashMap<>();
      global.put("code", "GLOBAL");
      global.put("name", "Administración");
      global.put(extra.getKey(), extra.getValue());
      doc.put("apps", List.of(global));
      var bad = json.readTree(importCall(Map.of("documento", doc), false));
      assertFalse(bad.get("ok").asBoolean());
      String reason = bad.get("error").asText();
      assertTrue(reason.contains("GLOBAL") && reason.contains(extra.getKey()), reason);
    }
  }

  /** P2.24: settings kept by scope key go with their client or app; nothing is left to inherit. */
  @Test
  void deletingAClientOrAnAppRemovesTheSettingsKeptByScopeKey() throws Exception {
    String clientId = clients.findByApp_Code(code).get(0).getClientId();
    for (String key : List.of("client:" + clientId, "app:" + code)) {
      var login = new es.construk.authserver.jpa.entity.EmailLoginOverride();
      login.setScopeKey(key);
      login.setEnabled(true);
      emailLoginOverrides.save(login);
      var mfa = new es.construk.authserver.jpa.entity.EmailMfaOverride();
      mfa.setScopeKey(key);
      mfa.setEnabled(true);
      emailMfaOverrides.save(mfa);
    }
    String other = "client:" + clients.findByApp_Code(code).get(1).getClientId();
    var kept = new es.construk.authserver.jpa.entity.EmailLoginOverride();
    kept.setScopeKey(other);
    kept.setEnabled(true);
    emailLoginOverrides.save(kept);

    adminApps.deleteClient(clientId);
    assertFalse(emailLoginOverrides.existsById("client:" + clientId));
    assertFalse(emailMfaOverrides.existsById("client:" + clientId));
    assertTrue(emailLoginOverrides.existsById(other), "another client keeps its own");
    assertTrue(emailLoginOverrides.existsById("app:" + code), "the app keeps its own");

    for (var c : clients.findByApp_Code(code)) adminApps.deleteClient(c.getClientId());
    assertFalse(emailLoginOverrides.existsById(other));
    // An app can only be deleted while it is empty.
    String empty = "CT" + UUID.randomUUID().toString().substring(0, 8);
    call("POST", "/admin/superadmin/apps", Map.of("code", empty, "name", "Empty app"));
    var ofApp = new es.construk.authserver.jpa.entity.EmailLoginOverride();
    ofApp.setScopeKey("app:" + empty);
    ofApp.setEnabled(true);
    emailLoginOverrides.save(ofApp);
    adminApps.deleteApp(empty);
    assertFalse(emailLoginOverrides.existsById("app:" + empty));
  }

  @Test
  void theGroupModeTravelsOnlyWhenItIsNotTheDefault() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> client = m(l(m(l(doc.get("apps")).get(0)).get("clients")).get(0));
    assertNull(client.get("groupMode"), "the default mode does not travel");
    String clientId = (String) client.get("clientId");
    client.put("groupMode", " choose ");
    var applied = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : applied.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("CLIENTE_MULTIGRUPO:ACTUALIZAR"), done.toString());
    assertEquals(
        es.construk.authserver.jpa.entity.GroupMode.CHOOSE,
        clients.findById(clientId).orElseThrow().getGroupMode());
    Map<String, Object> again = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var exported =
        l(m(l(again.get("apps")).get(0)).get("clients")).stream()
            .map(ConfigTransferApiTest::m)
            .filter(c -> clientId.equals(c.get("clientId")))
            .findFirst()
            .orElseThrow();
    assertEquals("CHOOSE", exported.get("groupMode"));
    // Same mode: nothing to do. An unknown mode is refused.
    var same = json.readTree(importCall(Map.of("documento", again), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());
    exported.put("groupMode", "EVERYTHING");
    assertFalse(json.readTree(importCall(Map.of("documento", again), false)).get("ok").asBoolean());
  }

  @Test
  void dpopAndTheEmailFactorSwitchesTravelAndAbsentMeansUnchanged() throws Exception {
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> client = m(l(m(l(doc.get("apps")).get(0)).get("clients")).get(0));
    assertNull(client.get("dpopBoundAccessTokens"), "DPoP off does not travel");
    assertNull(client.get("requirePushedAuthorizationRequests"), "PAR off does not travel");
    String clientId = (String) client.get("clientId");
    client.put("dpopBoundAccessTokens", true);
    client.put("requirePushedAuthorizationRequests", true);
    doc.put("emailMfa", List.of(Map.of("scope", "app", "code", code, "enabled", false)));

    var applied = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : applied.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("CLIENTE_DPOP:ACTUALIZAR"), done.toString());
    assertTrue(done.contains("CLIENTE_PAR:ACTUALIZAR"), done.toString());
    assertTrue(clients.findById(clientId).orElseThrow().isRequirePushedAuthorizationRequests());
    assertTrue(done.contains("CORREO_SEGUNDO_FACTOR:CREAR"), done.toString());
    assertTrue(clients.findById(clientId).orElseThrow().isDpopBoundAccessTokens());
    assertFalse(emailMfaOverrides.findById("app:" + code).orElseThrow().isEnabled());

    var full = call("GET", "/admin/superadmin/config/export", null);
    assertTrue(full.contains("\"emailMfa\""), full);
    Map<String, Object> again = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    var exported =
        l(m(l(again.get("apps")).get(0)).get("clients")).stream()
            .map(ConfigTransferApiTest::m)
            .filter(c -> clientId.equals(c.get("clientId")))
            .findFirst()
            .orElseThrow();
    assertEquals(Boolean.TRUE, exported.get("dpopBoundAccessTokens"));
    assertEquals(Boolean.TRUE, exported.get("requirePushedAuthorizationRequests"));
    // Absent: left as it is.
    exported.remove("dpopBoundAccessTokens");
    json.readTree(importCall(Map.of("documento", again), true));
    assertTrue(clients.findById(clientId).orElseThrow().isDpopBoundAccessTokens());
    // Only an explicit false switches a protection off.
    exported.put("dpopBoundAccessTokens", false);
    exported.put("requirePushedAuthorizationRequests", false);
    json.readTree(importCall(Map.of("documento", again), true));
    assertFalse(clients.findById(clientId).orElseThrow().isDpopBoundAccessTokens());
    assertFalse(clients.findById(clientId).orElseThrow().isRequirePushedAuthorizationRequests());

    // A switch without scope or code is refused.
    for (var broken :
        List.<Map<String, Object>>of(
            Map.of("code", code, "enabled", false), Map.of("scope", "app", "enabled", false))) {
      again.put("emailMfa", List.of(broken));
      assertFalse(json.readTree(importCall(Map.of("documento", again), false)).get("ok").asBoolean());
    }
  }

  @Test
  void theWebhookTravelsWithoutItsSecretAndIsImportedOffWhereItHasNone() throws Exception {
    var plain = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    assertNull(m(l(plain.get("apps")).get(0)).get("webhook"), "never configured: nothing travels");

    String secret =
        webhookAdmin.configure(code, true, "https://hooks.example.test/in", true).secret();
    assertNotNull(secret);
    String exported = call("GET", "/admin/superadmin/config/export?app=" + code, null);
    assertFalse(exported.contains(secret), "the signing secret never travels");
    Map<String, Object> doc = tree(exported);
    Map<String, Object> app = m(l(doc.get("apps")).get(0));
    assertEquals(
        Map.of("enabled", true, "url", "https://hooks.example.test/in", "roleEvents", true),
        app.get("webhook"));
    var same = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    // A copy of the app has no secret yet: the webhook arrives switched off.
    String copy = code + "W";
    app.put("code", copy);
    app.put("clients", List.of());
    app.put("audiences", List.of());
    app.remove("selfRegistration");
    json.readTree(importCall(Map.of("documento", doc), true));
    var copied = webhookAdmin.get(copy);
    assertFalse(copied.enabled());
    assertFalse(copied.hasSecret());
    assertEquals("https://hooks.example.test/in", copied.url());
    assertTrue(copied.roleEvents(), "role events travel with the webhook (P2.27)");

    // An older document without roleEvents keeps the current value.
    m(app.get("webhook")).remove("roleEvents");
    json.readTree(importCall(Map.of("documento", doc), true));
    assertTrue(webhookAdmin.get(copy).roleEvents());
  }

  @Test
  void openRegistrationTravelsWithTheAppAndOnlyWhenConfigured() throws Exception {
    var plain = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    assertNull(
        m(l(plain.get("apps")).get(0)).get("selfRegistration"),
        "an app that never configured open registration exports none");

    call(
        "PUT",
        "/admin/apps/" + code + "/self-registration",
        Map.of("enabled", true, "defaultRole", "reader", "termsVersion", "v1"));
    Map<String, Object> doc = tree(call("GET", "/admin/superadmin/config/export?app=" + code, null));
    Map<String, Object> app = m(l(doc.get("apps")).get(0));
    Map<String, Object> reg = m(app.get("selfRegistration"));
    assertEquals(true, reg.get("enabled"));
    assertEquals("reader", reg.get("defaultRole"));

    var same = json.readTree(importCall(Map.of("documento", doc), false));
    for (var action : same.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    reg.put("termsVersion", "v2");
    var applied = json.readTree(importCall(Map.of("documento", doc), true));
    var done = new HashSet<String>();
    for (var action : applied.get("acciones"))
      done.add(action.get("tipo").asText() + ":" + action.get("accion").asText());
    assertTrue(done.contains("REGISTRO_ABIERTO:ACTUALIZAR"), done.toString());
    var stored = tree(call("GET", "/admin/apps/" + code + "/self-registration", null));
    assertEquals("v2", stored.get("termsVersion"));

    // A copy of the app gets its role first, so the default role resolves in the new app.
    String copy = code + "R";
    app.put("code", copy);
    app.put("clients", List.of());
    app.put("audiences", List.of());
    json.readTree(importCall(Map.of("documento", doc), true));
    var copied = tree(call("GET", "/admin/apps/" + copy + "/self-registration", null));
    assertEquals(true, copied.get("enabled"));
    assertEquals("reader", copied.get("defaultRole"));

    app.put("code", code);
    app.remove("selfRegistration");
    json.readTree(importCall(Map.of("documento", doc), true));
    assertEquals(
        true,
        tree(call("GET", "/admin/apps/" + code + "/self-registration", null)).get("enabled"),
        "absent means unchanged");

    app.put("selfRegistration", new HashMap<>(Map.of("enabled", true, "defaultRole", "no-such-role")));
    var bad = json.readTree(importCall(Map.of("documento", doc), false));
    assertFalse(bad.get("ok").asBoolean(), "an unknown default role is rejected by the dry run");
  }

  @Test
  void importAppliesDefaultsToAMinimalDocument() throws Exception {
    String fresh = code + "M";
    Map<String, Object> minimal =
        Map.of(
            "formato",
            1,
            "apps",
            List.of(
                Map.of(
                    "code",
                    fresh,
                    "name",
                    "Minimal",
                    "clients",
                    List.of(
                        Map.of("clientId", fresh + "-min"),
                        Map.of("clientId", fresh + "-conf", "confidential", true, "requirePkce", true),
                        Map.of("clientId", fresh + "-conf2", "confidential", true)))));
    var applied =
        json.readTree(
            importCall(
                Map.of(
                    "documento",
                    minimal,
                    "secretos",
                    Map.of(fresh + "-conf", "first-long-secret-789", fresh + "-conf2", "second-long-secret-012")),
                true));
    assertTrue(applied.get("ok").asBoolean());
    var clientsOut =
        json.readTree(call("GET", "/admin/superadmin/config/export?app=" + fresh, null))
            .get("apps").get(0).get("clients");
    var client = clientsOut.get(2);
    assertEquals(fresh + "-min", client.get("clientId").asText());
    assertEquals("client_secret_basic", clientsOut.get(0).get("tokenEndpointAuthMethod").asText());
    assertEquals(900, client.get("accessTokenTtl").asLong());
    assertEquals(2592000, client.get("refreshTokenTtl").asLong());
    assertEquals("none", client.get("tokenEndpointAuthMethod").asText());
    assertEquals("public", client.get("subjectType").asText());
    var again = json.readTree(importCall(Map.of("documento", minimal), false));
    for (var action : again.get("acciones"))
      assertEquals("SIN_CAMBIOS", action.get("accion").asText(), action.toString());

    var all = json.readTree(call("GET", "/admin/superadmin/config/export", null));
    assertTrue(all.get("apps").size() >= 2);
    var blank = json.readTree(call("GET", "/admin/superadmin/config/export?app=", null));
    assertTrue(blank.get("apps").size() >= 2);
  }

  @Test
  void dryRunExplainsWhyADocumentCannotBeImported() throws Exception {
    String fresh = code + "B";
    List<Object> tooMany = new ArrayList<>();
    for (int i = 0; i <= 200; i++) tooMany.add(Map.of("code", "N" + i, "name", "n"));
    Map<String, String> expected = new LinkedHashMap<>();
    expected.put(json.writeValueAsString(List.of(Map.of("name", "x"))), "sin código");
    expected.put(json.writeValueAsString(List.of(Map.of("code", fresh))), "no tiene nombre");
    expected.put(
        json.writeValueAsString(
            List.of(Map.of("code", fresh, "name", "a"), Map.of("code", fresh, "name", "b"))),
        "repetida");
    expected.put(json.writeValueAsString(tooMany), "máximo");
    expected.put(
        json.writeValueAsString(
            List.of(Map.of("code", fresh, "name", "a", "audiences", List.of(Map.of("description", "x"))))),
        "audiencia sin valor");
    expected.put(
        json.writeValueAsString(
            List.of(
                Map.of(
                    "code",
                    fresh,
                    "name",
                    "a",
                    "audiences",
                    List.of(Map.of("aud", fresh + "-a", "endpoints", List.of(Map.of("pathPattern", "/x"))))))),
        "endpoint sin método");
    expected.put(
        json.writeValueAsString(List.of(Map.of("code", fresh, "name", "a", "clients", List.of(Map.of("confidential", false))))),
        "cliente sin client_id");
    expected.put(
        json.writeValueAsString(
            List.of(Map.of("code", fresh, "name", "a", "clients", List.of(Map.of("clientId", code + "-spa"))))),
        "pertenece a otra aplicación");
    expected.put(
        json.writeValueAsString(
            List.of(
                Map.of(
                    "code",
                    fresh,
                    "name",
                    "a",
                    "clients",
                    List.of(Map.of("clientId", fresh + "-x", "audiences", List.of("nope")))))),
        "no existe en la app");
    for (var entry : expected.entrySet()) {
      Map<String, Object> doc = Map.of("formato", 1, "apps", json.readValue(entry.getKey(), List.class));
      var plan = json.readTree(importCall(Map.of("documento", doc), false));
      assertFalse(plan.get("ok").asBoolean(), entry.getValue());
      assertTrue(plan.get("error").asText().contains(entry.getValue()), plan.toString());
    }
    assertTrue(apps.findByCode(fresh).isEmpty(), "nothing was written");
  }

  @Test
  void rejectsBadDocumentsAndNonSuperadmins() throws Exception {
    for (Object bad :
        List.of(
            Map.of("formato", 9, "apps", List.of()),
            Map.of("formato", 1, "apps", List.of()))) {
      var plan = json.readTree(importCall(Map.of("documento", bad), false));
      assertFalse(plan.get("ok").asBoolean(), "a dry run reports the problem");
      assertEquals(400, importStatus(Map.of("documento", bad), true), "applying fails");
    }
    mvc.perform(get("/admin/superadmin/config/export").with(identity("admin")))
        .andExpect(status().isForbidden());
    mvc.perform(
            post("/admin/superadmin/config/import")
                .with(identity("admin"))
                .contentType("application/json")
                .content("{}"))
        .andExpect(status().isForbidden());
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> tree(String text) throws Exception {
    return json.readValue(text, Map.class);
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> m(Object value) {
    return (Map<String, Object>) value;
  }

  @SuppressWarnings("unchecked")
  static List<Object> l(Object value) {
    return (List<Object>) value;
  }

  int importStatus(Object body, boolean apply) throws Exception {
    return mvc.perform(
            post("/admin/superadmin/config/import?aplicar=" + apply)
                .with(identity("superadmin"))
                .contentType("application/json")
                .content(json.writeValueAsString(body)))
        .andReturn()
        .getResponse()
        .getStatus();
  }

  String importCall(Object body, boolean apply) throws Exception {
    return call("POST", "/admin/superadmin/config/import?aplicar=" + apply, body);
  }

  RequestPostProcessor identity(String role) {
    return opaqueToken()
        .attributes(
            a -> {
              a.put("sub", "bootstrap");
              a.put("aud", "GLOBAL_ADMIN");
              a.put("client_id", "config-test");
            })
        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_" + role));
  }

  String call(String method, String path, Object body) throws Exception {
    var request = request(HttpMethod.valueOf(method), path).with(identity("superadmin"));
    if (body != null)
      request.contentType("application/json").content(json.writeValueAsString(body));
    return mvc.perform(request)
        .andExpect(status().isOk())
        .andReturn()
        .getResponse()
        .getContentAsString();
  }
}
