package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.*;
import es.construk.authserver.util.TokenDigests;
import java.net.URI;
import java.util.*;
import java.util.concurrent.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.util.UriComponentsBuilder;

abstract class BrowserSessionTestSupport extends SecurityFlowTestSupport {
  @Autowired JdbcTemplate jdbc;
  @Autowired OpSessionManager opSessions;
  @Autowired AdminSessionService sessions;
  @Autowired OpSessionRepository opRecords;
  @Autowired AuthorizationService authorization;
  @Autowired AdminUserService identities;

  void adminAudience(Fixture f) {
    App global =
        apps.findByCode("GLOBAL")
            .orElseGet(
                () -> {
                  var a = new App();
                  a.setCode("GLOBAL");
                  a.setName("Global");
                  return apps.save(a);
                });
    Role role =
        roles
            .findByAppCodeAndName("GLOBAL", "superadmin")
            .orElseGet(
                () -> {
                  var r = new Role();
                  r.setApp(global);
                  r.setName("superadmin");
                  return roles.save(r);
                });
    var ur = new UserRole();
    ur.setId(new UserRoleId(f.user().getUserId(), role.getId()));
    ur.setUser(f.user());
    ur.setRole(role);
    userRoles.save(ur);
    Audience aud =
        audiences
            .findByAud("GLOBAL_ADMIN")
            .orElseGet(
                () -> {
                  var a = new Audience();
                  a.setApp(global);
                  a.setAud("GLOBAL_ADMIN");
                  return audiences.save(a);
                });
    var ca = new ClientAudience();
    ca.setId(new ClientAudienceId(f.client().getClientId(), aud.getId()));
    ca.setClient(f.client());
    ca.setAudience(aud);
    clientAudiences.save(ca);
  }

  MockHttpServletRequestBuilder authorize(Fixture f, MockHttpSession browser, String prompt) {
    var request =
        get("/auth-server/authorize")
            .contextPath("/auth-server")
            .session(browser)
            .param("response_type", "code")
            .param("client_id", f.client().getClientId())
            .param("redirect_uri", "https://client.test/cb")
            .param("scope", "openid profile email offline_access")
            .param("code_challenge_method", "S256")
            .param(
                "code_challenge",
                codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge());
    if (prompt != null) request.param("prompt", prompt);
    return request;
  }

  String webCode(Fixture f, MockHttpSession browser, boolean fresh) throws Exception {
    String location =
        mvc.perform(authorize(f, browser, fresh ? "login" : null))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    if (location.contains("login.html"))
      location =
          mvc.perform(loginFor(f, browser, location))
              .andExpect(status().isFound())
              .andReturn()
              .getResponse()
              .getRedirectedUrl();
    for (int step = 0; step < 5; step++) {
      if (location.startsWith("https://client.test/cb")) {
        var params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        assertNull(params.getFirst("error"), location);
        return Objects.requireNonNull(params.getFirst("code"));
      }
      if (location.contains("/consent")) {
        location =
            mvc.perform(
                    post("/auth-server/consent/decide")
                        .contextPath("/auth-server")
                        .session(browser)
                        .with(csrf())
                        .param("decision", "accept")
                        .param("transaction_id", transactionId(location)))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      } else {
        location =
            mvc.perform(get(URI.create(location)).contextPath("/auth-server").session(browser))
                .andExpect(status().isFound())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
      }
    }
    throw new AssertionError(location);
  }

  Map<String, Object> redeem(Fixture f, String code) {
    return exchange(new Fixture(f.client(), f.user(), code, f.verifier()));
  }

  Map<String, Object> refresh(Fixture f, Map<String, Object> issued) {
    return tokenService.exchangeRefreshToken(
        clientAuthorization(f.client(), "client-secret"),
        (String) issued.get("refresh_token"),
        f.client().getClientId(),
        null);
  }

  String family(Map<String, Object> issued) {
    return tokens
        .findByAccessToken(TokenDigests.digest((String) issued.get("access_token")))
        .orElseThrow()
        .getFamilyId();
  }

  String bindingFor(String family) {
    return jdbc.queryForObject(
        "select g.binding_id from oidc_token_family f join oidc_authorization_grant g on"
            + " g.id=f.grant_id where f.id=?",
        String.class,
        family);
  }

  String opFor(String family) {
    return jdbc.queryForObject(
        "select op_session_id from oidc_op_client_binding where id=?",
        String.class,
        bindingFor(family));
  }
}
