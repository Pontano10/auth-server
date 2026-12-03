package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Audience;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ClientAudience;
import es.construk.authserver.jpa.entity.ClientAudienceId;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.service.MachineBrandService;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;

/** P2.30 (AFORIA AF-2): marcas de entidad dentro de una aplicación, registradas por máquina. */
class MachineBrandApiTest extends SecurityFlowTestSupport {
  private static final String SECRET = "machine-client-secret";

  @Autowired MachineBrandService brandService;

  record Side(App app, Client machine) {}

  Side side(App existing, String scope) {
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    App app = existing;
    if (app == null) {
      app = new App();
      app.setCode("BR-" + suffix);
      app.setName("Brands test");
      app = apps.save(app);
    }
    Audience audience = new Audience();
    audience.setApp(app);
    audience.setAud("auth-server-machine:" + app.getCode());
    audience = audiences.save(audience);
    Client machine = new Client("brm-" + suffix);
    machine.setApp(app);
    machine.setConfidential(true);
    machine.setClientSecretHash(passwords.encode(SECRET));
    machine.setAccessTokenTtl(300);
    ClientGrantType grant = new ClientGrantType();
    grant.setClient(machine);
    grant.setGrantType("client_credentials");
    machine.getAllowedGrantTypes().add(grant);
    ClientScope allowed = new ClientScope();
    allowed.setClient(machine);
    allowed.setScope(scope);
    machine.getAllowedScopes().add(allowed);
    machine = clients.saveAndFlush(machine);
    ClientAudience binding = new ClientAudience();
    binding.setId(new ClientAudienceId(machine.getClientId(), audience.getId()));
    binding.setClient(machine);
    binding.setAudience(audience);
    clientAudiences.saveAndFlush(binding);
    return new Side(app, machine);
  }

  String token(Side side, String scope) throws Exception {
    String basic =
        "Basic "
            + Base64.getEncoder()
                .encodeToString(
                    (side.machine().getClientId() + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
    MvcResult result =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .header("Authorization", basic)
                    .param("grant_type", "client_credentials")
                    .param("scope", scope))
            .andExpect(status().isOk())
            .andReturn();
    return com.jayway.jsonpath.JsonPath.read(
        result.getResponse().getContentAsString(), "$.access_token");
  }

  private ResultActions putBrand(String appCode, String slug, String token, String json)
      throws Exception {
    return mvc.perform(
        put("/auth-server/provision/apps/" + appCode + "/brands/" + slug)
            .contextPath("/auth-server")
            .header("Authorization", "Bearer " + token)
            .contentType(MediaType.APPLICATION_JSON)
            .content(json));
  }

  private int audited(String action, String target) {
    return jdbc.queryForObject(
        "select count(*) from audit_log where action = ? and target_id = ?",
        Integer.class,
        action,
        target);
  }

  @Test
  void registersReplacesListsAndDeletesBrandsIdempotently() throws Exception {
    Side side = side(null, "brands.write");
    String token = token(side, "brands.write");
    String code = side.app().getCode();
    String body =
        "{\"hosts\":[\"entradas.club-a.example.test\",\"club-a.example.test\"],\"title\":\"Club A\","
            + "\"color\":\"#1E40AF\",\"texts\":{\"en\":{\"title\":\"Club A EN\"}},\"footer\":\"© Club A\"}";

    putBrand(code, "club-a", token, body)
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.slug").value("club-a"))
        .andExpect(jsonPath("$.hosts[0]").value("club-a.example.test"))
        .andExpect(jsonPath("$.branding.title").value("Club A"))
        .andExpect(jsonPath("$.branding.color").value("#1e40af"))
        .andExpect(jsonPath("$.branding.texts.en.title").value("Club A EN"));
    putBrand(code, "club-a", token, body).andExpect(status().isOk());
    assertEquals(1, audited("MACHINE_PUT_BRAND", code + "/club-a"));

    // Replacing keeps a host that stays, drops one that goes and adds a new one.
    putBrand(
            code,
            "club-a",
            token,
            "{\"hosts\":[\"club-a.example.test\",\"socios.club-a.example.test\"],\"title\":\"Club A\"}")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.hosts.length()").value(2))
        .andExpect(jsonPath("$.hosts[1]").value("socios.club-a.example.test"))
        .andExpect(jsonPath("$.branding.color").doesNotExist());

    // A host belongs to one brand of the app.
    putBrand(code, "club-b", token, "{\"hosts\":[\"club-a.example.test\"],\"title\":\"B\"}")
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.error").value("host_in_use"));
    // The freed host can go to another brand.
    putBrand(code, "club-b", token, "{\"hosts\":[\"entradas.club-a.example.test\"],\"title\":\"B\"}")
        .andExpect(status().isOk());

    mvc.perform(
            get("/auth-server/provision/apps/" + code + "/brands")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(2))
        .andExpect(jsonPath("$[0].slug").value("club-a"));

    for (int i = 0; i < 2; i++)
      mvc.perform(
              delete("/auth-server/provision/apps/" + code + "/brands/club-b")
                  .contextPath("/auth-server")
                  .header("Authorization", "Bearer " + token)
                  .contentType(MediaType.APPLICATION_JSON))
          .andExpect(status().isNoContent());
    assertEquals(1, audited("MACHINE_DELETE_BRAND", code + "/club-b"));
    assertEquals(1, brandService.list(code).size());
  }

  @Test
  void rejectsBadSlugsHostsAndBrandingAndNeedsItsScope() throws Exception {
    Side side = side(null, "brands.write");
    String token = token(side, "brands.write");
    String code = side.app().getCode();
    putBrand(code, "Club_A", token, "{\"hosts\":[\"a.example.test\"]}")
        .andExpect(status().isUnprocessableEntity())
        .andExpect(jsonPath("$.error").value("invalid_brand_slug"));
    for (String hosts :
        List.of("[]", "[\"192.0.2.1\"]", "[\"A.example.test\"]", "[\"localhost\"]", "[\"a.example.test/x\"]")) {
      putBrand(code, "club", token, "{\"hosts\":" + hosts + "}")
          .andExpect(status().isUnprocessableEntity())
          .andExpect(jsonPath("$.error").value("invalid_brand_host"));
    }
    putBrand(code, "club", token, "{\"hosts\":[\"a.example.test\"],\"color\":\"red\"}")
        .andExpect(status().isUnprocessableEntity())
        .andExpect(jsonPath("$.error").value("invalid_branding"));
    putBrand(
            code,
            "club",
            token,
            "{\"hosts\":[\"a.example.test\"],\"logo\":\"data:image/svg+xml;base64,PHN2Zz4=\"}")
        .andExpect(status().isUnprocessableEntity())
        .andExpect(jsonPath("$.error").value("invalid_branding"));

    Side reader = side(null, "users.read");
    putBrand(reader.app().getCode(), "club", token(reader, "users.read"), "{\"hosts\":[\"a.example.test\"]}")
        .andExpect(status().isForbidden());
    // Another app's code in the path does not help either.
    putBrand(reader.app().getCode(), "club", token, "{\"hosts\":[\"a.example.test\"]}")
        .andExpect(status().isForbidden());
  }

  @Test
  void theLoginShowsTheEntityBrandOfTheValidatedRedirectHostOnly() throws Exception {
    Fixture f = fixture(false);
    App app = f.client().getApp();
    app.setBrandingTitle("Plataforma");
    app.setBrandingColor("#334155");
    app.setBrandingLang("es");
    app.setBrandingTitleEs("Plataforma ES");
    apps.save(app);

    MockHttpSession session = new MockHttpSession();
    String location = beginLogin(f, session);
    // No entity brand yet: the app brand, exactly as before.
    mvc.perform(
            get("/auth-server/login/branding")
                .contextPath("/auth-server")
                .session(session)
                .param("transaction_id", transactionId(location)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.title").value("Plataforma"))
        .andExpect(jsonPath("$.texts.es.title").value("Plataforma ES"));

    // A brand of another app on the same host never shows here.
    Side other = side(null, "brands.write");
    brandService.put(
        other.app().getCode(),
        "intruso",
        new MachineBrandService.BrandRequest(
            List.of("client.test"), "Intruso", null, null, null, null, null, null));
    mvc.perform(
            get("/auth-server/login/branding")
                .contextPath("/auth-server")
                .session(session)
                .param("transaction_id", transactionId(location)))
        .andExpect(jsonPath("$.title").value("Plataforma"));

    brandService.put(
        app.getCode(),
        "club-a",
        new MachineBrandService.BrandRequest(
            List.of("client.test"),
            "Club A",
            "#1e40af",
            "Entra con tu cuenta del club",
            null,
            Map.of("en", new es.construk.authserver.service.AppBranding.Texts("Club A EN", null)),
            null,
            null));
    brandService.put(
        app.getCode(),
        "club-b",
        new MachineBrandService.BrandRequest(
            List.of("club-b.example.test"), "Club B", null, null, null, null, null, null));
    mvc.perform(
            get("/auth-server/login/branding")
                .contextPath("/auth-server")
                .session(session)
                .param("transaction_id", transactionId(location)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.title").value("Club A"))
        .andExpect(jsonPath("$.color").value("#1e40af"))
        .andExpect(jsonPath("$.message").value("Entra con tu cuenta del club"))
        .andExpect(jsonPath("$.texts.es").doesNotExist())
        .andExpect(jsonPath("$.texts.en.title").value("Club A EN"))
        .andExpect(jsonPath("$.lang").value("es"));

    // Without a login transaction there is nothing to show.
    mvc.perform(get("/auth-server/login/branding").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.title").doesNotExist());
  }

  @Test
  void overlayKeepsTheAppValuesTheBrandDoesNotSet() {
    Map<String, Object> app =
        Map.of("title", "App", "logo", "data:x", "palette", Map.of(), "texts", Map.of(), "lang", "en");
    var onlyFooter = MachineBrandService.overlay(app, Map.of("footer", "© Club"));
    assertEquals("App", onlyFooter.get("title"));
    assertTrue(onlyFooter.containsKey("texts"));
    assertTrue(onlyFooter.containsKey("palette"));
    var colour = MachineBrandService.overlay(app, Map.of("color", "#000000"));
    assertFalse(colour.containsKey("palette"));
    assertTrue(colour.containsKey("texts"));
    assertSame(app, MachineBrandService.overlay(app, Map.of()));
  }
}
