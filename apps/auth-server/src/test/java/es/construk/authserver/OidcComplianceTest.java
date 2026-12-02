package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.util.TokenDigests;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Regression coverage for the interoperability corrections of 2026-10-08. Reuses only disposable H2
 * fixtures and the mocked mail sender of SecurityFlowTest.
 */
class OidcComplianceTest extends SecurityFlowTestSupport {
  private static final String SCOPES = "openid profile email offline_access";

  @org.springframework.beans.factory.annotation.Autowired
  org.springframework.transaction.PlatformTransactionManager transactionManager;

  @org.junit.jupiter.api.BeforeEach
  void ensurePushedAuthorizationStorage() {
    jdbc.execute(
        "CREATE TABLE IF NOT EXISTS oidc_pushed_authorization_request ("
            + "id varchar(64) PRIMARY KEY, client_id varchar(100) NOT NULL,"
            + "request_parameters text NOT NULL, created_at timestamp with time zone NOT NULL,"
            + "expires_at timestamp with time zone NOT NULL, consumed_at timestamp with time zone)");
    jdbc.update("DELETE FROM oidc_pushed_authorization_request");
  }

  @org.springframework.beans.factory.annotation.Autowired
  es.construk.authserver.service.JwtService jwtService;

  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.CsvSource({
    "false,false",
    "false,true",
    "true,false",
    "true,true"
  })
  void basicProfileConfidentialClientsAcceptCodeWithoutPkceAndOptionalNonce(
      boolean secretPost, boolean withNonce) throws Exception {
    var f = fixture(true);
    f.client().setRequirePkce(false);
    if (secretPost) f.client().setTokenEndpointAuthMethod("client_secret_post");
    clients.save(f.client());
    var request =
        get("/auth-server/authorize")
            .contextPath("/auth-server")
            .session(loggedSession(f))
            .param("client_id", f.client().getClientId())
            .param("redirect_uri", "https://client.test/cb")
            .param("scope", SCOPES)
            .param("response_type", "code")
            .param("state", "basic-profile-state");
    if (withNonce) request.param("nonce", "basic-profile-nonce");
    String location =
        mvc.perform(request)
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    var parameters =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams();
    assertEquals("basic-profile-state", parameters.getFirst("state"));
    assertNotNull(parameters.getFirst("code"));
    var exchange =
        post("/auth-server/token")
            .contextPath("/auth-server")
            .contentType("application/x-www-form-urlencoded")
            .param("grant_type", "authorization_code")
            .param("redirect_uri", "https://client.test/cb")
            .param("code", parameters.getFirst("code"));
    if (secretPost)
      exchange.param("client_id", f.client().getClientId()).param("client_secret", "client-secret");
    else
      exchange.header(
          "Authorization",
          "Basic "
              + java.util.Base64.getEncoder()
                  .encodeToString(
                      (f.client().getClientId() + ":client-secret")
                          .getBytes(StandardCharsets.UTF_8)));
    String body =
        mvc.perform(exchange)
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.refresh_token").isString())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String identity = JsonPath.read(body, "$.id_token");
    var claims = SignedJWT.parse(identity).getJWTClaimsSet();
    assertEquals(withNonce ? "basic-profile-nonce" : null, claims.getStringClaim("nonce"));
    assertEquals(java.util.List.of(f.client().getClientId()), claims.getAudience());
    assertNotNull(claims.getClaim("auth_time"));
  }

  @Test
  void requestedClaimsRemainDestinationBoundAcrossConsentCodeAndRefresh() throws Exception {
    var f = fixture(false);
    f.client().setAllowedClaims(new java.util.LinkedHashSet<>(java.util.List.of("email", "name")));
    clients.save(f.client());
    String claimsRequest =
        "{\"id_token\":{\"email\":null},\"userinfo\":{\"name\":null}}";
    String location =
        mvc.perform(
                authorize(get("/auth-server/authorize"), f, loggedSession(f, claimsRequest))
                    .param("claims", claimsRequest))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String code =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("code");

    var issued =
        tokenService.exchangeCodeForTokens(
            null, code, "https://client.test/cb", f.client().getClientId(), null, f.verifier());
    var idToken = SignedJWT.parse((String) issued.get("id_token")).getJWTClaimsSet();
    assertEquals(f.user().getEmail(), idToken.getStringClaim("email"));
    assertFalse(idToken.getClaims().containsKey("name"));
    assertFalse(idToken.getClaims().containsKey("email_verified"));
    var userInfo =
        tokenIntrospection.introspect((String) issued.get("access_token"), "access_token").claims();
    assertEquals(f.user().getUsername(), userInfo.get("name"));
    assertEquals(f.user().getEmail(), userInfo.get("email"));
    assertEquals(f.user().isEmailVerified(), userInfo.get("email_verified"));

    var refreshed =
        tokenService.exchangeRefreshToken(
            null, (String) issued.get("refresh_token"), f.client().getClientId(), null);
    var refreshedIdToken =
        SignedJWT.parse((String) refreshed.get("id_token")).getJWTClaimsSet();
    assertEquals(f.user().getEmail(), refreshedIdToken.getStringClaim("email"));
    assertFalse(refreshedIdToken.getClaims().containsKey("name"));
    var refreshedUserInfo =
        tokenIntrospection
            .introspect((String) refreshed.get("access_token"), "access_token")
            .claims();
    assertEquals(f.user().getUsername(), refreshedUserInfo.get("name"));
    assertEquals(f.user().getEmail(), refreshedUserInfo.get("email"));
  }

  @Test
  void unavailableEssentialClaimIsOmittedWithoutFailingTheAuthentication() throws Exception {
    var f = fixture(false);
    f.user().setEmail(null);
    users.save(f.user());
    f.client().setAllowedClaims(new java.util.LinkedHashSet<>(java.util.List.of("email")));
    clients.save(f.client());
    String claimsRequest = "{\"id_token\":{\"email\":{\"essential\":true}}}";
    String location =
        mvc.perform(
                authorize(
                        get("/auth-server/authorize"),
                        f,
                        loggedSession(f, claimsRequest),
                        "openid")
                    .param("claims", claimsRequest))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String code =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("code");

    var issued =
        tokenService.exchangeCodeForTokens(
            null, code, "https://client.test/cb", f.client().getClientId(), null, f.verifier());
    var idToken = SignedJWT.parse((String) issued.get("id_token")).getJWTClaimsSet();
    assertFalse(idToken.getClaims().containsKey("email"));
    var userInfo =
        tokenIntrospection.introspect((String) issued.get("access_token"), "access_token").claims();
    assertFalse(userInfo.containsKey("email"));
  }

  @Test
  void requestedSubjectValueMismatchFailsAuthentication() throws Exception {
    var f = fixture(false);
    String claimsRequest = "{\"id_token\":{\"sub\":{\"value\":\"another-user\"}}}";
    mvc.perform(
            authorize(get("/auth-server/authorize"), f, loggedSession(f, claimsRequest))
                .param("claims", claimsRequest))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string(
                    "Location",
                    org.hamcrest.Matchers.allOf(
                        org.hamcrest.Matchers.containsString("error=access_denied"),
                        org.hamcrest.Matchers.containsString("state=audit-state"))));
  }

  @Test
  void basicProfileOptionalHintsAndConsentBoundClaimsWork() throws Exception {
    var f = fixture(false);
    f.client().setAllowedClaims(Set.of("name"));
    clients.save(f.client());
    String requestedClaims = "{\"userinfo\":{\"name\":{\"essential\":true}}}";
    mvc.perform(
            authorize(get("/auth-server/authorize"), f, loggedSession(f, requestedClaims))
                .param("display", "popup")
                .param("ui_locales", "es en")
                .param("claims_locales", "es")
                .param("acr_values", "urn:example:unspecified")
                .param("claims", requestedClaims)
                .param("unrecognized_hint", "ignored"))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
  }

  @Test
  void basicProfileOptionalUserInfoBodyTransportIsNotEnabledByPreparingTheSuite() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    mvc.perform(
            post("/auth-server/userinfo")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("access_token", (String) issued.get("access_token")))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            post("/auth-server/userinfo")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + issued.get("access_token")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.sub").value(f.user().getUserId()));
  }

  @Test
  void oidcResourceSelectionIsAllowlistedAndIdentityKeepsItsClientAudience() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    var resource = new es.construk.authserver.jpa.entity.Audience();
    resource.setApp(f.client().getApp());
    resource.setAud("https://api.test/" + java.util.UUID.randomUUID());
    resource = audiences.save(resource);
    bindResource(f, resource);
    var otherResource = new es.construk.authserver.jpa.entity.Audience();
    otherResource.setApp(f.client().getApp());
    otherResource.setAud("https://other-api.test/" + java.util.UUID.randomUUID());
    otherResource = audiences.save(otherResource);
    bindResource(f, otherResource);
    mvc.perform(
            authorize(get("/auth-server/authorize"), f, session)
                .param("resource", "https://unregistered.test/api"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=invalid_target")));
    for (String invalidResource :
        new String[] {"/api", "https://api.test/#fragment", "https://api.test/%ZZ", ""}) {
      mvc.perform(
              authorize(get("/auth-server/authorize"), f, session)
                  .param("resource", invalidResource))
          .andExpect(status().isFound())
          .andExpect(
              header()
                  .string(
                      "Location", org.hamcrest.Matchers.containsString("error=invalid_target")));
    }
    mvc.perform(authorize(get("/auth-server/authorize"), f, session))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=invalid_target")));
    String location =
        mvc.perform(
                authorize(get("/auth-server/authorize"), f, session)
                    .param("resource", resource.getAud()))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String raw =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("code");
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "authorization_code")
                .param("client_id", f.client().getClientId())
                .param("code", raw)
                .param("redirect_uri", "https://client.test/cb")
                .param("code_verifier", f.verifier())
                .param("resource", otherResource.getAud()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "authorization_code")
                .param("client_id", f.client().getClientId())
                .param("code", raw)
                .param("redirect_uri", "https://client.test/cb")
                .param("code_verifier", f.verifier())
                .param("resource", resource.getAud(), otherResource.getAud()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "authorization_code")
                .param("client_id", f.client().getClientId())
                .param("code", raw)
                .param("redirect_uri", "https://client.test/cb")
                .param("code_verifier", f.verifier())
                .param("resource", ""))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));
    String issuedBody =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType("application/x-www-form-urlencoded")
                    .param("grant_type", "authorization_code")
                    .param("client_id", f.client().getClientId())
                    .param("code", raw)
                    .param("redirect_uri", "https://client.test/cb")
                    .param("code_verifier", f.verifier())
                    .param("resource", resource.getAud()))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String accessToken = JsonPath.read(issuedBody, "$.access_token");
    String refreshToken = JsonPath.read(issuedBody, "$.refresh_token");
    assertEquals(
        resource.getAud(),
        tokenIntrospection
            .introspect(accessToken, "access_token")
            .audience());
    assertEquals(
        java.util.List.of(f.client().getClientId()),
        SignedJWT.parse(JsonPath.read(issuedBody, "$.id_token")).getJWTClaimsSet().getAudience());

    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "refresh_token")
                .param("client_id", f.client().getClientId())
                .param("refresh_token", refreshToken)
                .param("resource", ""))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "refresh_token")
                .param("client_id", f.client().getClientId())
                .param("refresh_token", refreshToken)
                .param("resource", otherResource.getAud()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));
    String refreshedBody =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType("application/x-www-form-urlencoded")
                    .param("grant_type", "refresh_token")
                    .param("client_id", f.client().getClientId())
                    .param("refresh_token", refreshToken)
                    .param("resource", resource.getAud()))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String nextRefreshToken = JsonPath.read(refreshedBody, "$.refresh_token");
    String refreshedWithoutResource =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType("application/x-www-form-urlencoded")
                    .param("grant_type", "refresh_token")
                    .param("client_id", f.client().getClientId())
                    .param("refresh_token", nextRefreshToken))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertEquals(
        resource.getAud(),
        tokenIntrospection
            .introspect(JsonPath.read(refreshedWithoutResource, "$.access_token"), "access_token")
            .audience());
    String preservedRefreshToken = JsonPath.read(refreshedWithoutResource, "$.refresh_token");
    clientAudiences.deleteById(
        new es.construk.authserver.jpa.entity.ClientAudienceId(
            f.client().getClientId(), resource.getId()));
    clientAudiences.flush();
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "refresh_token")
                .param("client_id", f.client().getClientId())
                .param("refresh_token", preservedRefreshToken))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));
  }

  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.ValueSource(
      strings = {"custom-", "https://api.test/#fragment-"})
  void withdrawnNonResourceAudienceCannotBeRefreshed(String audiencePrefix) throws Exception {
    var f = fixture(false);
    var custom = new es.construk.authserver.jpa.entity.Audience();
    custom.setApp(f.client().getApp());
    custom.setAud(audiencePrefix + java.util.UUID.randomUUID());
    custom = audiences.save(custom);
    bindResource(f, custom);

    var issued = exchange(f);
    assertEquals(
        custom.getAud(),
        tokenIntrospection
            .introspect((String) issued.get("access_token"), "access_token")
            .audience());
    var rotated =
        tokenService.exchangeRefreshToken(
            null, (String) issued.get("refresh_token"), f.client().getClientId(), null);
    String refresh = (String) rotated.get("refresh_token");
    assertEquals(
        custom.getAud(),
        tokenIntrospection
            .introspect((String) rotated.get("access_token"), "access_token")
            .audience());

    clientAudiences.deleteById(
        new es.construk.authserver.jpa.entity.ClientAudienceId(
            f.client().getClientId(), custom.getId()));
    clientAudiences.flush();
    var denied =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () -> tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null));
    assertEquals("invalid_target", denied.getCode());
    assertFalse(tokens.findByRefreshToken(TokenDigests.digest(refresh)).orElseThrow().isRevoked());

    var replacement = new es.construk.authserver.jpa.entity.Audience();
    replacement.setApp(f.client().getApp());
    replacement.setAud("replacement-" + java.util.UUID.randomUUID());
    replacement = audiences.save(replacement);
    bindResource(f, replacement);
    var stillDenied =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () -> tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null));
    assertEquals("invalid_target", stillDenied.getCode());

    bindResource(f, custom);
    var restored = tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null);
    assertEquals(
        custom.getAud(),
        tokenIntrospection
            .introspect((String) restored.get("access_token"), "access_token")
            .audience());
  }

  @Test
  void removingLegacyAudienceAssignmentDisablesTheLegacyFallbackForRefresh() throws Exception {
    var f = fixture(false);
    var legacy = audiences.findByAud(f.client().getApp().getCode()).orElseThrow();
    bindResource(f, legacy);
    var issued = exchange(f);
    f.client().setAudiencePolicyConfigured(true);
    clients.saveAndFlush(f.client());
    clientAudiences.deleteById(
        new es.construk.authserver.jpa.entity.ClientAudienceId(
            f.client().getClientId(), legacy.getId()));
    clientAudiences.flush();

    var denied =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () ->
                tokenService.exchangeRefreshToken(
                    null, (String) issued.get("refresh_token"), f.client().getClientId(), null));
    assertEquals("invalid_target", denied.getCode());
  }

  private void bindResource(
      SecurityFlowTestSupport.Fixture fixture, es.construk.authserver.jpa.entity.Audience resource) {
    var binding = new es.construk.authserver.jpa.entity.ClientAudience();
    binding.setId(
        new es.construk.authserver.jpa.entity.ClientAudienceId(
            fixture.client().getClientId(), resource.getId()));
    binding.setClient(fixture.client());
    binding.setAudience(resource);
    clientAudiences.save(binding);
  }

  @Test
  void oidcFamilyLockDoesNotDependOnTheInitialCredentialRow() throws Exception {
    var f = fixture(false);
    var original = exchange(f);
    var rotated =
        tokenService.exchangeRefreshToken(
            null, (String) original.get("refresh_token"), f.client().getClientId(), null);
    var root =
        tokens
            .findByAccessToken(TokenDigests.digest((String) original.get("access_token")))
            .orElseThrow();
    tokens.deleteById(root.getId());
    tokens.flush();
    assertTrue(families.existsById(root.getFamilyId()));
    var renewed =
        tokenService.exchangeRefreshToken(
            null, (String) rotated.get("refresh_token"), f.client().getClientId(), null);
    assertTrue(tokenIntrospection.introspect((String) renewed.get("access_token"), null).active());
  }

  @Test
  void oidcLogoutRejectsForeignIssuerSubjectClientAndInvalidSignatures() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    for (String invalid :
        java.util.List.of(
            jwtService.signIdToken(
                b ->
                    b.issuer("https://other.test")
                        .subject(f.user().getUserId())
                        .audience(f.client().getClientId())
                        .issueTime(new java.util.Date())
                        .expirationTime(
                            java.util.Date.from(java.time.Instant.now().plusSeconds(60)))),
            jwtService.signIdToken(
                b ->
                    b.issuer(jwtService.getIssuer())
                        .subject("another-user")
                        .audience(f.client().getClientId())
                        .issueTime(new java.util.Date())
                        .expirationTime(
                            java.util.Date.from(java.time.Instant.now().plusSeconds(60)))),
            jwtService.signAccessToken(
                b ->
                    b.issuer(jwtService.getIssuer())
                        .subject(f.user().getUserId())
                        .audience(f.client().getClientId())))) {
      mvc.perform(
              get("/auth-server/logout")
                  .contextPath("/auth-server")
                  .session(session)
                  .param("id_token_hint", invalid))
          .andExpect(status().isBadRequest());
    }
    String valid = (String) exchange(f).get("id_token");
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("id_token_hint", valid)
                .param("client_id", "another-client"))
        .andExpect(status().isBadRequest());
    var parts = valid.split("\\.");
    parts[2] = (parts[2].startsWith("A") ? "B" : "A") + parts[2].substring(1);
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("id_token_hint", String.join(".", parts)))
        .andExpect(status().isBadRequest());
    String expired =
        jwtService.signIdToken(
            b ->
                b.issuer(jwtService.getIssuer())
                    .subject(f.user().getUserId())
                    .audience(f.client().getClientId())
                    .issueTime(java.util.Date.from(java.time.Instant.now().minusSeconds(120)))
                    .expirationTime(java.util.Date.from(java.time.Instant.now().minusSeconds(60))));
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("id_token_hint", expired))
        .andExpect(status().isOk());
    mvc.perform(
            get("/auth-server/logout").contextPath("/auth-server").param("id_token_hint", expired))
        .andExpect(status().isBadRequest());
  }

  @Test
  void oidcPromptNoneAndExpiredAuthenticationCannotIssueCodes() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    mvc.perform(authorize(get("/auth-server/authorize"), f, session).param("prompt", "none login"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=invalid_request")));
    mvc.perform(authorize(get("/auth-server/authorize"), f, session).param("max_age", "-1"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=invalid_request")));
    mvc.perform(
            authorize(get("/auth-server/authorize"), f, session)
                .param("max_age", "0")
                .param("prompt", "none"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
  }

  @Test
  void oidcJwtAccessTokensAreSignedTypedScopedAndRevocable() throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(es.construk.authserver.data.internal.AccessTokenFormat.JWT);
    clients.save(f.client());
    var issued = exchange(f);
    String raw = (String) issued.get("access_token");
    var jwt = SignedJWT.parse(raw);
    assertEquals("at+jwt", jwt.getHeader().getType().toString());
    var jwksBody =
        mvc.perform(get("/auth-server/jwks").contextPath("/auth-server"))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    var key =
        (com.nimbusds.jose.jwk.RSAKey)
            com.nimbusds.jose.jwk.JWKSet.parse(jwksBody).getKeyByKeyId(jwt.getHeader().getKeyID());
    assertTrue(jwt.verify(new com.nimbusds.jose.crypto.RSASSAVerifier(key.toRSAPublicKey())));
    var claims = jwt.getJWTClaimsSet();
    assertEquals("https://auth.test/auth-server", claims.getIssuer());
    assertEquals(f.user().getUserId(), claims.getSubject());
    assertEquals(f.client().getClientId(), claims.getStringClaim("client_id"));
    assertEquals(SCOPES, claims.getStringClaim("scope"));
    assertNotNull(claims.getJWTID());
    assertNotEquals(java.util.List.of(f.client().getClientId()), claims.getAudience());
    assertTrue(tokens.findByAccessToken(TokenDigests.digest(raw)).isPresent());
    mvc.perform(
            post("/auth-server/userinfo")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + raw))
        .andExpect(status().isOk());
    mvc.perform(
            post("/auth-server/revoke")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("client_id", f.client().getClientId())
                .param("token", raw)
                .param("token_type_hint", "access_token"))
        .andExpect(status().isOk());
    assertFalse(tokenIntrospection.introspect(raw, "access_token").active());
    mvc.perform(
            post("/auth-server/userinfo")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + issued.get("id_token")))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void oidcRefreshScopeReductionDoesNotReduceTheOriginalGrant() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    var reduced =
        tokenService.exchangeRefreshToken(
            null, (String) issued.get("refresh_token"), f.client().getClientId(), null, "openid");
    assertEquals("openid", reduced.get("scope"));
    assertEquals(
        "openid",
        tokenIntrospection
            .introspect((String) reduced.get("access_token"), "access_token")
            .scope());
    var restored =
        tokenService.exchangeRefreshToken(
            null, (String) reduced.get("refresh_token"), f.client().getClientId(), null);
    assertEquals(SCOPES, restored.get("scope"));
    var emptyScope =
        tokenService.exchangeRefreshToken(
            null, (String) restored.get("refresh_token"), f.client().getClientId(), null, "");
    assertEquals(SCOPES, emptyScope.get("scope"));
  }

  @Test
  void codeCannotRedeemScopesRemovedAfterAuthorization() throws Exception {
    var f = fixture(false);
    long existingTokens = tokens.count();
    removeClientScope(f, "profile");

    var denied =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class, () -> exchange(f));
    assertEquals("invalid_grant", denied.getCode());
    assertFalse(codes.findById(TokenDigests.digest(f.code())).orElseThrow().isUsed());
    assertEquals(existingTokens, tokens.count());
  }

  @Test
  void refreshCanOnlyRequestScopesStillAllowedToTheClient() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String refresh = (String) issued.get("refresh_token");
    removeClientScope(f, "profile");

    var omitted =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () -> tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null));
    assertEquals("invalid_scope", omitted.getCode());
    var empty =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () -> tokenService.exchangeRefreshToken(null, refresh, f.client().getClientId(), null, ""));
    assertEquals("invalid_scope", empty.getCode());
    var explicit =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () ->
                tokenService.exchangeRefreshToken(
                    null, refresh, f.client().getClientId(), null, "openid profile"));
    assertEquals("invalid_scope", explicit.getCode());
    assertFalse(tokens.findByRefreshToken(TokenDigests.digest(refresh)).orElseThrow().isRevoked());

    var narrowed =
        tokenService.exchangeRefreshToken(
            null, refresh, f.client().getClientId(), null, "openid email");
    assertEquals("openid email", narrowed.get("scope"));
    assertEquals(
        "openid email",
        tokenIntrospection
            .introspect((String) narrowed.get("access_token"), "access_token")
            .scope());

    restoreClientScope(f, "profile");
    var restored =
        tokenService.exchangeRefreshToken(
            null, (String) narrowed.get("refresh_token"), f.client().getClientId(), null);
    assertEquals(SCOPES, restored.get("scope"));
  }

  @Test
  void removingOfflineAccessStopsRefreshEvenWhenAccessScopeIsReduced() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    removeClientScope(f, "offline_access");

    var denied =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () ->
                tokenService.exchangeRefreshToken(
                    null,
                    (String) issued.get("refresh_token"),
                    f.client().getClientId(),
                    null,
                    "openid email"));
    assertEquals("invalid_scope", denied.getCode());
  }

  private void removeClientScope(Fixture f, String scope) {
    new org.springframework.transaction.support.TransactionTemplate(transactionManager)
        .executeWithoutResult(
            ignored -> {
              var client = clients.findById(f.client().getClientId()).orElseThrow();
              client.getAllowedScopes().removeIf(s -> scope.equals(s.getScope()));
              clients.saveAndFlush(client);
            });
  }

  private void restoreClientScope(Fixture f, String scope) {
    new org.springframework.transaction.support.TransactionTemplate(transactionManager)
        .executeWithoutResult(
            ignored -> {
              var client = clients.findById(f.client().getClientId()).orElseThrow();
              var allowed = new es.construk.authserver.jpa.entity.client.ClientScope();
              allowed.setClient(client);
              allowed.setScope(scope);
              client.getAllowedScopes().add(allowed);
              clients.saveAndFlush(client);
            });
  }

  @Test
  void oidcRefreshReuseRevokesOnlyItsOwnFamily() throws Exception {
    var f = fixture(false);
    var first = exchange(f);
    var other = fixture(false);
    var otherCode = codes.findById(TokenDigests.digest(other.code())).orElseThrow();
    otherCode.setClient(f.client());
    otherCode.setUser(f.user());
    codes.save(otherCode);
    var independent =
        tokenService.exchangeCodeForTokens(
            null,
            other.code(),
            "https://client.test/cb",
            f.client().getClientId(),
            null,
            other.verifier());
    var rotated =
        tokenService.exchangeRefreshToken(
            null, (String) first.get("refresh_token"), f.client().getClientId(), null);
    assertThrows(
        es.construk.authserver.exception.RefreshTokenReuseException.class,
        () ->
            tokenService.exchangeRefreshToken(
                null, (String) first.get("refresh_token"), f.client().getClientId(), null));
    assertFalse(
        tokenIntrospection
            .introspect((String) rotated.get("access_token"), "access_token")
            .active());
    assertTrue(
        tokenIntrospection
            .introspect((String) independent.get("access_token"), "access_token")
            .active());
  }

  @Test
  void oidcConcurrentRefreshOfTheSameCredentialCannotCreateTwoLiveBranches() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    var executor = java.util.concurrent.Executors.newFixedThreadPool(2);
    var start = new java.util.concurrent.CountDownLatch(1);
    var successful = new java.util.concurrent.CopyOnWriteArrayList<Map<String, Object>>();
    var rejected = new java.util.concurrent.atomic.AtomicInteger();
    try {
      var futures = new java.util.ArrayList<java.util.concurrent.Future<?>>();
      for (int i = 0; i < 2; i++)
        futures.add(
            executor.submit(
                () -> {
                  try {
                    start.await();
                    successful.add(
                        tokenService.exchangeRefreshToken(
                            null,
                            (String) issued.get("refresh_token"),
                            f.client().getClientId(),
                            null));
                  } catch (es.construk.authserver.exception.RefreshTokenReuseException ex) {
                    rejected.incrementAndGet();
                  } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException(ex);
                  }
                }));
      start.countDown();
      for (var future : futures) future.get(120, java.util.concurrent.TimeUnit.SECONDS);
      assertEquals(1, successful.size());
      assertEquals(1, rejected.get());
      assertFalse(
          tokenIntrospection
              .introspect((String) successful.getFirst().get("access_token"), "access_token")
              .active());
    } finally {
      executor.shutdownNow();
    }
  }

  @Test
  void oidcRefreshPreservesAuthenticationEvidence() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    String location =
        mvc.perform(authorize(get("/auth-server/authorize"), f, session))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String code =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("code");
    var issued =
        tokenService.exchangeCodeForTokens(
            null, code, "https://client.test/cb", f.client().getClientId(), null, f.verifier());
    var refreshed =
        tokenService.exchangeRefreshToken(
            null, (String) issued.get("refresh_token"), f.client().getClientId(), null);
    var original = SignedJWT.parse((String) issued.get("id_token")).getJWTClaimsSet();
    var renewed = SignedJWT.parse((String) refreshed.get("id_token")).getJWTClaimsSet();
    assertNotNull(original.getClaim("auth_time"));
    assertEquals(original.getClaim("auth_time"), renewed.getClaim("auth_time"));
    assertEquals(java.util.List.of("pwd"), renewed.getClaim("amr"));
    assertNull(renewed.getClaim("nonce"));
  }

  @Test
  void staleTransactionRestartsLoginInsteadOfFailing() throws Exception {
    var f = fixture(false);
    mvc.perform(
            authorize(get("/auth-server/authorize"), f, new MockHttpSession())
                .param("transaction_id", "00000000-0000-4000-8000-000000000000"))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string(
                    "Location",
                    org.hamcrest.Matchers.startsWith("/auth-server/login.html?transaction_id=")));
  }

  @Test
  void oidcAnonymousPostSurvivesLoginAndForcedLoginDoesNotLoop() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    // Force reauthentication from a form request without a CSRF token, as allowed for this
    // endpoint.
    String loginPage =
        mvc.perform(
                authorize(post("/auth-server/authorize"), f, session)
                    .contentType("application/x-www-form-urlencoded")
                    .param("max_age", "0")
                    .param("prompt", "login consent"))
            .andExpect(status().isFound())
            .andExpect(
                header()
                    .string(
                        "Location",
                        org.hamcrest.Matchers.startsWith(
                            "/auth-server/login.html?transaction_id=")))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String resumed =
        mvc.perform(loginFor(f, session, loginPage))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(resumed.contains("max_age=0"));
    assertTrue(resumed.contains("prompt=login%20consent"));
    mvc.perform(get(URI.create(resumed)).contextPath("/auth-server").session(session))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("/consent")));
  }

  @Test
  void oidcLogoutWithoutRedirectKeepsConfirmationAndCsrfProtection() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    String hint = (String) exchange(f).get("id_token");
    mvc.perform(
            post("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("id_token_hint", hint))
        .andExpect(status().isForbidden());
    mvc.perform(
            post("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .with(csrf())
                .param("id_token_hint", hint))
        .andExpect(status().isSeeOther())
        .andExpect(header().string("Location", "/auth-server/logged-out.html"));
    assertTrue(session.isInvalid());
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .param("id_token_hint", "bad.jwt.value"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  private MockHttpSession loggedSession(Fixture f) throws Exception {
    return loggedSession(f, null);
  }

  private MockHttpSession loggedSession(Fixture f, String claims) throws Exception {
    Consent consent = new Consent();
    consent.setClient(f.client());
    consent.setUser(f.user());
    consent.setScopes(SCOPES);
    consent.setClaims(claims);
    consents.save(consent);
    var session = new MockHttpSession();
    String loginPage = beginLogin(f, session);
    String resumed =
        mvc.perform(loginFor(f, session, loginPage))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    mvc.perform(get(URI.create(resumed)).contextPath("/auth-server").session(session))
        .andExpect(status().isFound());
    return session;
  }

  private MockHttpServletRequestBuilder authorize(
      MockHttpServletRequestBuilder request, Fixture f, MockHttpSession session) {
    return authorize(request, f, session, SCOPES);
  }

  private MockHttpServletRequestBuilder authorize(
      MockHttpServletRequestBuilder request, Fixture f, MockHttpSession session, String scope) {
    return request
        .contextPath("/auth-server")
        .session(session)
        .param("response_type", "code")
        .param("client_id", f.client().getClientId())
        .param("redirect_uri", "https://client.test/cb")
        .param("scope", scope)
        .param("state", "audit-state")
        .param("nonce", "audit-nonce")
        .param(
            "code_challenge",
            codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge())
        .param("code_challenge_method", "S256");
  }

  @Test
  void oidcAuthorizationAcceptsPost() throws Exception {
    var f = fixture(false);
    mvc.perform(
            authorize(post("/auth-server/authorize"), f, loggedSession(f))
                .contentType("application/x-www-form-urlencoded")
                .with(csrf()))
        .andExpect(status().isFound());
  }

  @Test
  void oidcUserInfoAcceptsPost() throws Exception {
    var f = fixture(false);
    String access = (String) exchange(f).get("access_token");
    mvc.perform(
            post("/auth-server/userinfo")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + access))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.sub").value(f.user().getUserId()));
  }

  @Test
  void oidcPromptLoginRequestsReauthentication() throws Exception {
    var f = fixture(false);
    var response =
        mvc.perform(
                authorize(get("/auth-server/authorize"), f, loggedSession(f))
                    .param("prompt", "login"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse();
    assertTrue(
        response.getRedirectedUrl().contains("/login.html"),
        "prompt=login should initiate fresh authentication, not return invalid_request");
  }

  @Test
  void oidcMaxAgeZeroRequestsReauthentication() throws Exception {
    var f = fixture(false);
    var response =
        mvc.perform(
                authorize(get("/auth-server/authorize"), f, loggedSession(f)).param("max_age", "0"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse();
    assertTrue(
        response.getRedirectedUrl().contains("/login.html"),
        "max_age=0 should initiate fresh authentication, not immediately issue a code");
  }

  @Test
  void oidcMaxAgeReturnsAuthenticationTime() throws Exception {
    var f = fixture(false);
    String location =
        mvc.perform(
                authorize(get("/auth-server/authorize"), f, loggedSession(f))
                    .param("max_age", "3600"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String rawCode = null;
    for (String parameter : URI.create(location).getRawQuery().split("&")) {
      if (parameter.startsWith("code="))
        rawCode = URLDecoder.decode(parameter.substring(5), StandardCharsets.UTF_8);
    }
    assertNotNull(rawCode, "An authenticated session with consent should return a code");
    var issued =
        tokenService.exchangeCodeForTokens(
            null, rawCode, "https://client.test/cb", f.client().getClientId(), null, f.verifier());
    assertNotNull(
        SignedJWT.parse((String) issued.get("id_token")).getJWTClaimsSet().getClaim("auth_time"),
        "max_age requires auth_time in the returned ID token");
  }

  @Test
  void oidcRefreshReportsEffectiveScope() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    String body =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType("application/x-www-form-urlencoded")
                    .param("grant_type", "refresh_token")
                    .param("client_id", f.client().getClientId())
                    .param("refresh_token", (String) issued.get("refresh_token"))
                    .param("scope", "openid"))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String access = JsonPath.read(body, "$.access_token");
    String effectiveScope = tokenIntrospection.introspect(access, "access_token").scope();
    Map<String, Object> payload = JsonPath.parse(body).read("$");
    assertTrue(
        "openid".equals(effectiveScope) || effectiveScope.equals(payload.get("scope")),
        "A scope different from the request must be accurately reported in the token response");
  }

  @Test
  void oidcRefreshRejectsUnknownScope() throws Exception {
    var f = fixture(false);
    var issued = exchange(f);
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "refresh_token")
                .param("client_id", f.client().getClientId())
                .param("refresh_token", (String) issued.get("refresh_token"))
                .param("scope", "openid ungranted-scope"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_scope"));
  }

  @Test
  void oidcLogoutAcceptsHintWithoutMandatoryRedirectOrClientId() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    String idToken = (String) exchange(f).get("id_token");
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("id_token_hint", idToken))
        .andExpect(status().isOk()); // A confirmation page is allowed; no redirect was requested.
  }

  @Test
  void signOutPagesCarryTheBrandOnlyOfTheClientTheHintProves() throws Exception {
    var f = fixture(false);
    var app = f.client().getApp();
    app.setBrandingTitle("Marca de prueba");
    apps.save(app);
    var session = loggedSession(f);
    String hint = (String) exchange(f).get("id_token");
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .session(session)
                .param("id_token_hint", hint))
        .andExpect(status().isOk())
        .andExpect(content().string(org.hamcrest.Matchers.containsString("data-branding=\"logout\"")))
        .andExpect(content().string(org.hamcrest.Matchers.containsString("assets/branding.js")));
    assertEquals(
        f.client().getClientId(),
        session.getAttribute(es.construk.authserver.controller.LogoutController.BRAND_CLIENT));
    mvc.perform(get("/auth-server/logout/branding").contextPath("/auth-server").session(session))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.title").value("Marca de prueba"));

    // After signing out, the "signed out" page keeps that brand through a fresh, short session.
    var result =
        mvc.perform(
                post("/auth-server/logout")
                    .contextPath("/auth-server")
                    .session(session)
                    .with(csrf())
                    .param("id_token_hint", hint))
            .andExpect(status().isSeeOther())
            .andReturn();
    assertTrue(session.isInvalid());
    var fresh = (MockHttpSession) result.getRequest().getSession(false);
    assertNotNull(fresh);
    assertNotSame(session, fresh);
    assertEquals(300, fresh.getMaxInactiveInterval());
    assertNull(fresh.getAttribute("SPRING_SECURITY_CONTEXT"));
    mvc.perform(get("/auth-server/logout/branding").contextPath("/auth-server").session(fresh))
        .andExpect(jsonPath("$.title").value("Marca de prueba"));

    // Naming a client without a hint proves nothing: no brand, and an earlier one is forgotten.
    mvc.perform(
            get("/auth-server/logout")
                .contextPath("/auth-server")
                .session(fresh)
                .param("client_id", f.client().getClientId()))
        .andExpect(status().isOk());
    assertNull(fresh.getAttribute(es.construk.authserver.controller.LogoutController.BRAND_CLIENT));
    mvc.perform(get("/auth-server/logout/branding").contextPath("/auth-server").session(fresh))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.title").doesNotExist());
    mvc.perform(get("/auth-server/logout/branding").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.title").doesNotExist());
  }

  @Test
  void oidcDiscoveryAdvertisesClientAuthMethodsAndPushedAuthorizationRequests() throws Exception {
    mvc.perform(get("/auth-server/.well-known/openid-configuration").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.request_uri_parameter_supported").value(false))
        .andExpect(
            jsonPath("$.pushed_authorization_request_endpoint")
                .value("https://auth.test/auth-server/par"))
        .andExpect(jsonPath("$.require_pushed_authorization_requests").value(false))
        .andExpect(
            jsonPath("$.token_endpoint_auth_methods_supported")
                .value(
                    org.hamcrest.Matchers.contains(
                        "client_secret_basic", "client_secret_post", "private_key_jwt", "none")))
        .andExpect(
            jsonPath("$.token_endpoint_auth_signing_alg_values_supported")
                .value(org.hamcrest.Matchers.contains("RS256", "PS256", "ES256")));
  }

  @Test
  void oidcRequestUriFailsExplicitly() throws Exception {
    var f = fixture(false);
    String location =
        mvc.perform(
            authorize(get("/auth-server/authorize"), f, loggedSession(f))
                .param("request_uri", "https://client.test/signed-request.jwt"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(location.contains("error=invalid_request"), location);
  }

  @Test
  void pushedAuthorizationRequestIsAuthenticatedOpaqueBoundAndSingleUse() throws Exception {
    var f = fixture(true);
    String body =
        mvc.perform(pushedRequest(f))
            .andExpect(status().isCreated())
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(header().string("Pragma", "no-cache"))
            .andExpect(jsonPath("$.expires_in").value(90))
            .andReturn()
            .getResponse()
            .getContentAsString();
    String requestUri = JsonPath.read(body, "$.request_uri");
    assertTrue(
        requestUri.matches("urn:ietf:params:oauth:request_uri:[A-Za-z0-9_-]{43}"), requestUri);

    String location =
        mvc.perform(
                get("/auth-server/authorize")
                    .contextPath("/auth-server")
                    .session(loggedSession(f))
                    .param("client_id", f.client().getClientId())
                    .param("request_uri", requestUri))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(location.startsWith("https://client.test/cb?code="), location);
    assertTrue(location.contains("state=par-state"), location);
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from oidc_pushed_authorization_request where consumed_at is not null",
            Integer.class));

    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("client_id", f.client().getClientId())
                .param("request_uri", requestUri))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void pushedAuthorizationRequestRejectsUntrustedReferencesOverridesAndWrongClient() throws Exception {
    var f = fixture(true);
    String body =
        mvc.perform(pushedRequest(f))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String requestUri = JsonPath.read(body, "$.request_uri");

    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("client_id", f.client().getClientId())
                .param("request_uri", "https://attacker.test/request.jwt"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("client_id", f.client().getClientId())
                .param("request_uri", requestUri)
                .param("scope", "openid admin"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));

    var other = fixture(false);
    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("client_id", other.client().getClientId())
                .param("request_uri", requestUri))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void pushedAuthorizationSupportsRegisteredPublicAndPostAuthenticationMethods() throws Exception {
    var publicClient = fixture(false);
    String publicResponse =
        mvc.perform(pushedRequest(publicClient))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertTrue(JsonPath.read(publicResponse, "$.request_uri").toString().startsWith("urn:"));

    var postClient = fixture(true);
    postClient.client().setTokenEndpointAuthMethod("client_secret_post");
    clients.save(postClient.client());
    String postResponse =
        mvc.perform(pushedRequest(postClient))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertTrue(JsonPath.read(postResponse, "$.request_uri").toString().startsWith("urn:"));
  }

  @Test
  void pushedAuthorizationRejectsExpiredReferencesAndOversizedBodies() throws Exception {
    var f = fixture(true);
    String body =
        mvc.perform(pushedRequest(f))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String requestUri = JsonPath.read(body, "$.request_uri");
    jdbc.update(
        "UPDATE oidc_pushed_authorization_request SET expires_at = ? WHERE id = ?",
        java.sql.Timestamp.from(java.time.Instant.parse("2000-01-01T00:00:00Z")),
        java.util.HexFormat.of()
            .formatHex(
                java.security.MessageDigest.getInstance("SHA-256")
                    .digest(requestUri.getBytes(StandardCharsets.UTF_8))));
    mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .param("client_id", f.client().getClientId())
                .param("request_uri", requestUri))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));

    mvc.perform(
            post("/auth-server/par")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .content("x".repeat(16_385)))
        .andExpect(status().isPayloadTooLarge())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void pushedAuthorizationRequestRequiresRegisteredRedirectAndRejectsMalformedBodies() throws Exception {
    var f = fixture(true);
    mvc.perform(
            post("/auth-server/par")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .header("Authorization", basic(f.client().getClientId(), "client-secret"))
                .param("client_id", f.client().getClientId())
                .param("response_type", "code")
                .param("redirect_uri", "https://attacker.test/callback")
                .param("scope", "openid")
                .param("code_challenge", challenge(f.verifier()))
                .param("code_challenge_method", "S256"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));

    mvc.perform(
            post("/auth-server/par")
                .contextPath("/auth-server")
                .queryParam("state", "must-not-be-in-query")
                .contentType("application/x-www-form-urlencoded")
                .header("Authorization", basic(f.client().getClientId(), "client-secret")))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));

    mvc.perform(
            post("/auth-server/par")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .header("Authorization", basic(f.client().getClientId(), "client-secret"))
                .param("client_id", f.client().getClientId())
                .param("request_uri", "https://client.test/external.jwt"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  private MockHttpServletRequestBuilder pushedRequest(Fixture f) throws Exception {
    var request = post("/auth-server/par")
        .contextPath("/auth-server")
        .contentType("application/x-www-form-urlencoded")
        .param("response_type", "code")
        .param("client_id", f.client().getClientId())
        .param("redirect_uri", "https://client.test/cb")
        .param("scope", SCOPES)
        .param("state", "par-state")
        .param("nonce", "par-nonce")
        .param("code_challenge", challenge(f.verifier()))
        .param("code_challenge_method", "S256");
    if (!f.client().isConfidential()) return request;
    if ("client_secret_post".equals(f.client().getTokenEndpointAuthMethod()))
      return request.param("client_secret", "client-secret");
    return request.header("Authorization", basic(f.client().getClientId(), "client-secret"));
  }

  private String basic(String clientId, String secret) {
    return "Basic "
        + java.util.Base64.getEncoder()
            .encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }

  private String challenge(String verifier) throws Exception {
    return java.util.Base64.getUrlEncoder()
        .withoutPadding()
        .encodeToString(
            java.security.MessageDigest.getInstance("SHA-256")
                .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
  }

  @Test
  void oidcRequestObjectFailsExplicitly() throws Exception {
    var f = fixture(false);
    String location =
        mvc.perform(
                authorize(get("/auth-server/authorize"), f, loggedSession(f))
                    .param("request", "unsupported.jwt.object"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(
        location.contains("error=request_not_supported"),
        "An unsupported request object must produce request_not_supported");
  }

  @Test
  void oidcMalformedTokenRequestReturnsOAuthJsonError() throws Exception {
    var f = fixture(false);
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", "authorization_code")
                .param("client_id", f.client().getClientId())
                .param("redirect_uri", "https://client.test/cb")) // Missing required code.
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void oidcReviewMissingGrantTypeIsInvalidRequest() throws Exception {
    var f = fixture(false);
    mvc.perform(
            post("/auth-server/token")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("client_id", f.client().getClientId()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
  }

  @Test
  void oidcReviewMissingResponseTypeUsesTrustedErrorRedirect() throws Exception {
    var f = fixture(false);
    mvc.perform(baseAuthorize(f, loggedSession(f)))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=invalid_request")))
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("state=review-state")));
  }

  @Test
  void oidcReviewUnsupportedResponseModeDoesNotIssueCode() throws Exception {
    var f = fixture(false);
    mvc.perform(
            baseAuthorize(f, loggedSession(f))
                .param("response_type", "code")
                .param("response_mode", "unsupported-mode"))
        .andExpect(status().isBadRequest())
        .andExpect(header().doesNotExist("Location"));
  }

  @Test
  void oidcReviewIdTokenHintForOtherSubjectCannotSilentlyAuthorizeCurrentUser() throws Exception {
    var f = fixture(false);
    var other = fixture(false);
    var code = codes.findById(TokenDigests.digest(f.code())).orElseThrow();
    code.setUser(other.user());
    codes.save(code);
    String hint = (String) exchange(f).get("id_token");
    mvc.perform(
            baseAuthorize(f, loggedSession(f))
                .param("response_type", "code")
                .param("prompt", "none")
                .param("id_token_hint", hint))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
  }

  @Test
  void oidcReviewLocalesDisplayAndAcrMeetMinimumTolerance() throws Exception {
    var f = fixture(false);
    mvc.perform(
            baseAuthorize(f, loggedSession(f))
                .param("response_type", "code")
                .param("display", "popup")
                .param("ui_locales", "es en")
                .param("claims_locales", "es")
                .param("acr_values", "urn:example:level2"))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
  }

  @Test
  void oidcReviewUserInfoRejectsInvalidBearerWithStandardChallenge() throws Exception {
    mvc.perform(
            get("/auth-server/userinfo")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer invalid-token"))
        .andExpect(status().isUnauthorized())
        .andExpect(
            header()
                .string("WWW-Authenticate", org.hamcrest.Matchers.containsString("invalid_token")));
  }

  @Test
  void oidcErrorsAreConsistentForGetAndFormPostAndDoNotTrustAmbiguousRedirects() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    for (boolean form : new boolean[] {false, true}) {
      for (String age : java.util.List.of("not-an-integer", "9999999999999999999999999")) {
        mvc.perform(
                reviewRequest(form, f, session)
                    .param("response_type", "code")
                    .param("max_age", age))
            .andExpect(status().isFound())
            .andExpect(
                header()
                    .string(
                        "Location", org.hamcrest.Matchers.containsString("error=invalid_request")))
            .andExpect(
                header()
                    .string(
                        "Location", org.hamcrest.Matchers.containsString("state=review-state")));
      }
      mvc.perform(reviewRequest(form, f, session))
          .andExpect(status().isFound())
          .andExpect(
              header()
                  .string(
                      "Location", org.hamcrest.Matchers.containsString("error=invalid_request")));
      mvc.perform(reviewRequest(form, f, session).param("response_type", "code", "code"))
          .andExpect(status().isFound())
          .andExpect(
              header()
                  .string(
                      "Location", org.hamcrest.Matchers.containsString("error=invalid_request")));
      for (String parameter : java.util.List.of("client_id", "redirect_uri")) {
        mvc.perform(
                reviewRequest(form, f, session)
                    .param("response_type", "code")
                    .param(parameter, "untrusted"))
            .andExpect(status().isBadRequest())
            .andExpect(header().doesNotExist("Location"));
      }
      mvc.perform(
              reviewRequest(form, f, session)
                  .param("response_type", "code")
                  .param("state", "ambiguous"))
          .andExpect(status().isFound())
          .andExpect(
              header()
                  .string(
                      "Location",
                      org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("state="))));
      for (String mode : java.util.List.of("fragment", "form_post", "unknown")) {
        mvc.perform(
                reviewRequest(form, f, session)
                    .param("response_type", "code")
                    .param("response_mode", mode))
            .andExpect(status().isBadRequest())
            .andExpect(header().doesNotExist("Location"))
            .andExpect(content().string(""));
      }
      mvc.perform(
              reviewRequest(form, f, session)
                  .param("response_type", "code")
                  .param("response_mode", "query"))
          .andExpect(status().isFound())
          .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
    }
  }

  @Test
  void oidcAuthorizationHintRejectsForeignIssuerAudienceSignatureAndAccessTokens()
      throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    var issued = exchange(f);
    String valid = (String) issued.get("id_token");
    var parts = valid.split("\\.");
    parts[2] = (parts[2].startsWith("A") ? "B" : "A") + parts[2].substring(1);
    for (String hint :
        java.util.List.of(
            "bad.jwt.value",
            String.join(".", parts),
            (String) issued.get("access_token"),
            identityHint(f.user().getUserId(), "other-client", jwtService.getIssuer(), false),
            identityHint(
                f.user().getUserId(), f.client().getClientId(), "https://other.test", false))) {
      mvc.perform(
              baseAuthorize(f, session).param("response_type", "code").param("id_token_hint", hint))
          .andExpect(status().isFound())
          .andExpect(
              header()
                  .string(
                      "Location", org.hamcrest.Matchers.containsString("error=invalid_request")));
    }
  }

  @Test
  void oidcMatchingHintMayBeExpiredAndSurvivesReauthenticationAndConsent() throws Exception {
    var f = fixture(false);
    var session = loggedSession(f);
    String hint =
        identityHint(f.user().getUserId(), f.client().getClientId(), jwtService.getIssuer(), true);
    mvc.perform(
            baseAuthorize(f, session)
                .param("response_type", "code")
                .param("prompt", "none")
                .param("id_token_hint", hint))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")));
    String loginPage =
        mvc.perform(
                baseAuthorize(f, session)
                    .param("response_type", "code")
                    .param("prompt", "login consent")
                    .param("response_mode", "query")
                    .param("id_token_hint", hint))
            .andExpect(status().isFound())
            .andExpect(
                header()
                    .string(
                        "Location",
                        org.hamcrest.Matchers.startsWith(
                            "/auth-server/login.html?transaction_id=")))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String resumed =
        mvc.perform(loginFor(f, session, loginPage))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertTrue(resumed.contains("id_token_hint="));
    assertTrue(resumed.contains("response_mode=query"));
    mvc.perform(get(URI.create(resumed)).contextPath("/auth-server").session(session))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("/consent")));
    var selected = new org.springframework.mock.web.MockHttpServletRequest();
    selected.setSession(session);
    selected.setParameter("transaction_id", transactionId(resumed));
    var context = es.construk.authserver.web.PreAuthContext.get(selected);
    assertEquals(hint, context.getReq().getIdTokenHint());
    assertTrue(context.continuation().contains("id_token_hint="));
  }

  @Test
  void oidcInteractiveHintForAnotherIdentityReauthenticatesAndDoesNotLoop() throws Exception {
    var f = fixture(false);
    var other = fixture(false);
    var session = loggedSession(f);
    String hint =
        identityHint(
            other.user().getUserId(), f.client().getClientId(), jwtService.getIssuer(), false);
    String loginPage =
        mvc.perform(
                baseAuthorize(f, session)
                    .param("response_type", "code")
                    .param("id_token_hint", hint))
            .andExpect(status().isFound())
            .andExpect(
                header()
                    .string(
                        "Location",
                        org.hamcrest.Matchers.startsWith(
                            "/auth-server/login.html?transaction_id=")))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    String resumed =
        mvc.perform(loginFor(f, session, loginPage))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    mvc.perform(get(URI.create(resumed)).contextPath("/auth-server").session(session))
        .andExpect(status().isFound())
        .andExpect(
            header()
                .string("Location", org.hamcrest.Matchers.containsString("error=login_required")));
  }

  @Test
  void oidcDiscoveryAdvertisesOnlyImplementedResponseMode() throws Exception {
    mvc.perform(get("/auth-server/.well-known/openid-configuration").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.response_modes_supported[0]").value("query"))
        .andExpect(jsonPath("$.response_modes_supported.length()").value(1));
  }

  @Test
  void oidcMalformedRequestEchoesUnambiguousStateEvenIfItExceedsTheGrantLimit() throws Exception {
    var f = fixture(false);
    String state = "long-state-".repeat(15) + " +&/?#";
    String location =
        mvc.perform(
                baseAuthorize(f, loggedSession(f))
                    .param("response_type", "code")
                    .param("max_age", "malformed")
                    .with(
                        request -> {
                          request.setParameter("state", state);
                          return request;
                        }))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    var query =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams();
    assertEquals("invalid_request", query.getFirst("error"));
    assertEquals(state, URLDecoder.decode(query.getFirst("state"), StandardCharsets.UTF_8));
  }

  private String identityHint(String subject, String client, String issuer, boolean expired) {
    var now = java.time.Instant.now();
    return jwtService.signIdToken(
        b ->
            b.issuer(issuer)
                .subject(subject)
                .audience(client)
                .issueTime(java.util.Date.from(now.minusSeconds(120)))
                .expirationTime(java.util.Date.from(now.plusSeconds(expired ? -60 : 120))));
  }

  private MockHttpServletRequestBuilder reviewRequest(
      boolean form, Fixture f, MockHttpSession session) {
    return reviewAuthorize(
        form
            ? post("/auth-server/authorize").contentType("application/x-www-form-urlencoded")
            : get("/auth-server/authorize"),
        f,
        session);
  }

  private MockHttpServletRequestBuilder baseAuthorize(Fixture f, MockHttpSession session) {
    return reviewAuthorize(get("/auth-server/authorize"), f, session);
  }

  private MockHttpServletRequestBuilder reviewAuthorize(
      MockHttpServletRequestBuilder builder, Fixture f, MockHttpSession session) {
    return builder
        .contextPath("/auth-server")
        .session(session)
        .param("client_id", f.client().getClientId())
        .param("redirect_uri", "https://client.test/cb")
        .param("scope", SCOPES)
        .param("state", "review-state")
        .param("nonce", "review-nonce")
        .param(
            "code_challenge",
            codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge())
        .param("code_challenge_method", "S256");
  }
}
