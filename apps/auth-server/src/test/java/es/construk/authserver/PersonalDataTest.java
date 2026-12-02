package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import es.construk.authserver.data.request.PersonalDataRequest;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.service.AccountDataService;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.authserver.service.PersonalDataService;
import es.construk.sendmail.EmailClient;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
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
class PersonalDataTest {
  static final byte[] PNG = es.construk.authserver.security.TestImages.png(2, 2);

  @MockitoBean EmailClient mail;
  @Autowired MockMvc mvc;
  @Autowired UserRepository users;
  @Autowired PersonalDataService personalData;
  @Autowired AccountDataService accountData;
  @Autowired AuthLoginEventService loginEvents;
  @Autowired JdbcTemplate jdbc;

  String newUser() {
    var user = new User();
    user.setUsername("pd-" + UUID.randomUUID());
    user.setPasswordHash("fixture-hash");
    user.setPasswordChangedAt(Instant.now());
    user.setEmail(user.getUsername() + "@example.test");
    return users.save(user).getUserId();
  }

  RequestPostProcessor superadmin() {
    return opaqueToken()
        .attributes(
            a -> {
              a.put("sub", "bootstrap");
              a.put("aud", "GLOBAL_ADMIN");
              a.put("client_id", "pd-test");
            })
        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_superadmin"));
  }

  @Test
  void everyFieldIsOptionalAndAnEmptyOneClearsIt() {
    String id = newUser();
    assertNull(personalData.get(id).displayName());
    var saved =
        personalData.update(
            id,
            new PersonalDataRequest(" Ana Pérez ", "+34 600 123 456", "Jefa de obra", "es-ES", "Europe/Madrid"));
    assertEquals("Ana Pérez", saved.displayName());
    assertEquals("Europe/Madrid", saved.timeZone());
    var cleared = personalData.update(id, new PersonalDataRequest("  ", null, null, null, null));
    assertNull(cleared.displayName());
    assertNull(cleared.phone());
  }

  @Test
  void aSuperadminEditsTheDataButAnotherUserCannot() throws Exception {
    String id = newUser();
    String body =
        "{\"displayName\":\"Ana Pérez\",\"jobTitle\":\"Jefa de obra\",\"phone\":\"+34 600 123 456\","
            + "\"locale\":\"es-ES\",\"timeZone\":\"Europe/Madrid\"}";
    mvc.perform(
            put("/admin/user/" + id + "/personal-data")
                .with(superadmin())
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .content(body))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.jobTitle").value("Jefa de obra"));
    assertEquals("Europe/Madrid", personalData.get(id).timeZone());
    mvc.perform(
            put("/admin/user/" + id + "/personal-data")
                .with(
                    opaqueToken()
                        .attributes(
                            a -> {
                              a.put("sub", "someone-else");
                              a.put("aud", "GLOBAL_ADMIN");
                              a.put("client_id", "pd-test");
                            })
                        .authorities(new SimpleGrantedAuthority("ROLE_GLOBAL_admin")))
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .content(body))
        .andExpect(status().isForbidden());
  }

  @Test
  void invalidValuesAreRejected() {
    String id = newUser();
    for (var bad :
        new PersonalDataRequest[] {
          new PersonalDataRequest(null, "no-es-un-telefono", null, null, null),
          new PersonalDataRequest(null, null, null, "español!", null),
          new PersonalDataRequest(null, null, null, null, "Marte/Olympus"),
          new PersonalDataRequest("x".repeat(101), null, null, null, null),
          new PersonalDataRequest("a\u0007b", null, null, null, null)
        }) {
      var e = assertThrows(ResponseStatusException.class, () -> personalData.update(id, bad));
      assertEquals(400, e.getStatusCode().value());
    }
  }

  @Test
  void thePhotoTypeComesFromItsBytesAndItsSizeIsBounded() throws Exception {
    String id = newUser();
    assertEquals(
        415,
        assertThrows(ResponseStatusException.class, () -> personalData.setPhoto(id, "<svg/>".getBytes()))
            .getStatusCode()
            .value());
    assertEquals(
        413,
        assertThrows(
                ResponseStatusException.class,
                () -> personalData.setPhoto(id, java.util.Arrays.copyOf(PNG, PersonalDataService.MAX_PHOTO_BYTES + 1)))
            .getStatusCode()
            .value());
    personalData.setPhoto(id, PNG);
    assertTrue(personalData.get(id).hasPhoto());
    mvc.perform(get("/admin/user/" + id + "/photo").with(superadmin()))
        .andExpect(status().isOk())
        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.contentType").value("image/png"))
        .andExpect(
            org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.data")
                .value(java.util.Base64.getEncoder().encodeToString(PNG)));
    personalData.deletePhoto(id);
    assertFalse(personalData.get(id).hasPhoto());
    mvc.perform(get("/admin/user/" + id + "/photo").with(superadmin()))
        .andExpect(status().isNotFound());
  }

  @Test
  void theExportListsWhatTheServerHoldsAndErasureAnonymizesTheAccount() throws Exception {
    String id = newUser();
    String email = users.findById(id).orElseThrow().getEmail();
    personalData.update(id, new PersonalDataRequest("Ana", "+34600123456", null, null, null));
    personalData.setPhoto(id, PNG);
    loginEvents.logEvent(id, "web", "PASSWORD", true, null, "203.0.113.5", "Mozilla/5.0 (Windows NT 10.0) Chrome/129 Safari/537");

    var export = accountData.export(id);
    assertEquals(email, ((java.util.Map<?, ?>) export.get("cuenta")).get("correo"));
    assertEquals(1, ((java.util.List<?>) export.get("accesos")).size());
    var login = (java.util.Map<?, ?>) ((java.util.List<?>) export.get("accesos")).get(0);
    assertEquals("203.0.113.5", login.get("ip"));
    assertEquals("Chrome en Windows", login.get("navegador"));
    mvc.perform(get("/admin/user/" + id + "/data-export").with(superadmin()))
        .andExpect(status().isOk())
        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.cuenta.correo").value(email));

    accountData.erase(id);

    var user = users.findById(id).orElseThrow();
    assertNull(user.getEmail());
    assertFalse(user.isEnabled());
    assertTrue(user.getUsername().startsWith("eliminado-"));
    assertFalse(personalData.get(id).hasPhoto());
    assertNull(personalData.get(id).displayName());
    assertEquals(0, jdbc.queryForObject("select count(*) from oidc_user_profile where user_id=?", Long.class, id));
  }

  @Test
  void anAdministratorCannotBeErasedUntilTheRoleIsRemoved() {
    String id = newUser();
    jdbc.update("insert into oidc_app (code, name, access_token_format) values ('GLOBAL', 'Global', 'INHERIT')"
        + " on conflict do nothing");
    Long appId = jdbc.queryForObject("select id from oidc_app where code='GLOBAL' order by id limit 1", Long.class);
    jdbc.update("insert into oidc_role (app_id, name) values (?, 'superadmin') on conflict do nothing", appId);
    Long roleId = jdbc.queryForObject("select id from oidc_role where app_id=? and name='superadmin' order by id limit 1", Long.class, appId);
    jdbc.update("insert into oidc_user_role (user_id, role_id) values (?, ?)", id, roleId);

    var e = assertThrows(ResponseStatusException.class, () -> accountData.erase(id));
    assertEquals(409, e.getStatusCode().value());
    assertNotNull(users.findById(id).orElseThrow().getEmail());
  }

  static final byte[] JPEG = es.construk.authserver.security.TestImages.tinyJpeg();
  static final byte[] WEBP = es.construk.authserver.security.TestImages.webp();

  int statusOf(Runnable r) {
    return assertThrows(ResponseStatusException.class, r::run).getStatusCode().value();
  }

  @Test
  void everyInvalidFieldIsRejectedAndValidOnesAreTrimmed() {
    String id = newUser();
    String ok = "x";
    assertEquals(400, statusOf(() -> personalData.update(id, new PersonalDataRequest("a".repeat(101), null, null, null, null))));
    assertEquals(400, statusOf(() -> personalData.update(id, new PersonalDataRequest("a\u0007b", null, null, null, null))));
    assertEquals(400, statusOf(() -> personalData.update(id, new PersonalDataRequest(null, "abc", null, null, null))));
    assertEquals(400, statusOf(() -> personalData.update(id, new PersonalDataRequest(null, null, ok.repeat(101), null, null))));
    assertEquals(400, statusOf(() -> personalData.update(id, new PersonalDataRequest(null, null, null, "es_ES!", null))));
    assertEquals(400, statusOf(() -> personalData.update(id, new PersonalDataRequest(null, null, null, null, "Mars/Base"))));
    var saved = personalData.update(id, new PersonalDataRequest("  Ana  ", "+34 600 000 000", " Dev ", "es-ES", "Europe/Madrid"));
    assertEquals("Ana", saved.displayName());
    assertEquals("Dev", saved.jobTitle());
    var again = personalData.update(id, new PersonalDataRequest("   ", null, null, null, null));
    assertNull(again.displayName());
  }

  @Test
  void photosOfEveryFormatAreAcceptedAndOthersRefused() {
    String id = newUser();
    personalData.setPhoto(id, JPEG);
    assertEquals("image/jpeg", personalData.photo(id).contentType());
    personalData.setPhoto(id, WEBP);
    assertEquals("image/webp", personalData.photo(id).contentType());
    personalData.setPhoto(id, PNG);
    assertEquals("image/png", personalData.photo(id).contentType());
    assertEquals(400, statusOf(() -> personalData.setPhoto(id, new byte[0])));
    assertEquals(400, statusOf(() -> personalData.setPhoto(id, null)));
    assertEquals(415, statusOf(() -> personalData.setPhoto(id, new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13})));
    assertEquals(415, statusOf(() -> personalData.setPhoto(id, new byte[] {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'A', 'V', 'E', 0})));
    assertEquals(413, statusOf(() -> personalData.setPhoto(id, new byte[PersonalDataService.MAX_PHOTO_BYTES + 1])));
    // ASVS 5.2.6: a pixel flood is refused before it is stored.
    assertEquals(422, statusOf(() -> personalData.setPhoto(id, es.construk.authserver.security.TestImages.png(5000, 1))));
    personalData.deletePhoto(id);
    personalData.deletePhoto(id);
    assertEquals(404, statusOf(() -> personalData.photo(id)));
  }

  @Test
  void anUnknownUserIsNotFound() {
    String ghost = UUID.randomUUID().toString();
    assertEquals(404, statusOf(() -> personalData.get(ghost)));
    assertEquals(404, statusOf(() -> personalData.update(ghost, new PersonalDataRequest(null, null, null, null, null))));
    assertEquals(404, statusOf(() -> personalData.setPhoto(ghost, PNG)));
    assertEquals(404, statusOf(() -> personalData.deletePhoto(ghost)));
  }

  @Test
  void veryLongIpAndUserAgentAreClippedWhenLogged() {
    String id = newUser();
    loginEvents.logSuccessLogin(id, "pd-test", "1".repeat(80), "u".repeat(400), null, null, null);
    assertEquals(45, jdbc.queryForObject("select max(length(ip_address)) from oidc_auth_success_login where user_id=?", Integer.class, id));
    assertEquals(256, jdbc.queryForObject("select max(length(user_agent)) from oidc_auth_success_login where user_id=?", Integer.class, id));
  }

  @Autowired es.construk.authserver.controller.AdminPersonalDataController controller;

  @Test
  void theOwnerUploadsAPhotoAsBase64AndBadPayloadsAreRefused() {
    String id = newUser();
    var principal = new es.construk.authserver.config.SecurityUser(users.findById(id).orElseThrow(), java.util.List.of());
    org.springframework.security.core.context.SecurityContextHolder.getContext()
        .setAuthentication(
            new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                principal, null, principal.getAuthorities()));
    try {
      var ok = new es.construk.authserver.data.request.PhotoRequest(java.util.Base64.getEncoder().encodeToString(PNG));
      assertTrue(controller.setPhoto(id, ok).hasPhoto());
      assertEquals(400, statusOf(() -> controller.setPhoto(id, new es.construk.authserver.data.request.PhotoRequest("***"))));
      assertEquals(400, statusOf(() -> controller.setPhoto(id, new es.construk.authserver.data.request.PhotoRequest(null))));
    } finally {
      org.springframework.security.core.context.SecurityContextHolder.clearContext();
    }
  }

  @Test
  void exportAndEraseOfAnUnknownUserAreNotFound() {
    String ghost = UUID.randomUUID().toString();
    assertEquals(404, statusOf(() -> accountData.export(ghost)));
    assertEquals(404, statusOf(() -> accountData.erase(ghost)));
  }

  @Test
  void theExportShowsTheSecondFactorOfAUserWhoHasOne() {
    String id = newUser();
    jdbc.update("update oidc_user set require_mfa=true, mfa_method='TOTP' where user_id=?", id);
    var account = (java.util.Map<?, ?>) accountData.export(id).get("cuenta");
    assertEquals("TOTP", account.get("segundoFactor"));
  }
}
