package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.Constants;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Audience;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ClientAudience;
import es.construk.authserver.jpa.entity.ClientAudienceId;
import es.construk.authserver.jpa.entity.ServiceAccessToken;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.service.ClientAuthenticationService;
import es.construk.authserver.service.JwtService;
import es.construk.authserver.util.TokenDigests;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.context.jdbc.Sql;
import org.springframework.test.web.servlet.MvcResult;

@Sql(
    statements =
        "CREATE TABLE IF NOT EXISTS oidc_client_assertion_replay ("
            + "id varchar(64) NOT NULL PRIMARY KEY, client_id varchar(100) NOT NULL, "
            + "expires_at timestamp with time zone NOT NULL)")
class ClientCredentialsFlowTest extends SecurityFlowTestSupport {
  private static final String SECRET = "machine-client-secret";
  @Autowired JwtService jwtService;
  @Test
  void opaqueMachineCredentialIsDigestStoredIntrospectableAndRevocableWithoutUserState()
      throws Exception {
    Client client = machineClient(AccessTokenFormat.OPAQUE, true);
    long userGrantsBefore =
        jdbc.queryForObject(
            "select count(*) from oidc_authorization_grant where client_id = ?",
            Long.class,
            client.getClientId());

    String token = issue(client, "api.read", null);
    ServiceAccessToken stored =
        serviceTokens.findByAccessToken(TokenDigests.digest(token)).orElseThrow();
    assertTrue(TokenDigests.matches(token, stored.getAccessToken()));
    assertNotEquals(token, stored.getAccessToken());
    assertEquals(resource(client), stored.getAudience());
    assertEquals("api.read", stored.getScopes());
    assertEquals(
        userGrantsBefore,
        jdbc.queryForObject(
            "select count(*) from oidc_authorization_grant where client_id = ?",
            Long.class,
            client.getClientId()));

    mvc.perform(introspect(client, token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(true))
        .andExpect(jsonPath("$.sub").value(client.getClientId()))
        .andExpect(jsonPath("$.client_id").value(client.getClientId()))
        .andExpect(jsonPath("$.scope").value("api.read"))
        .andExpect(jsonPath("$.aud").value(resource(client)))
        .andExpect(jsonPath("$.roles").doesNotExist())
        .andExpect(jsonPath("$.email").doesNotExist());
    assertEquals(
        client.getClientId(),
        introspector.introspect(token).getAttribute("sub"));
    mvc.perform(
            get("/auth-server/userinfo")
                .contextPath("/auth-server")
                .header("Authorization", "Bearer " + token))
        .andExpect(status().isForbidden());

    Client otherClient = machineClient(AccessTokenFormat.OPAQUE, true);
    mvc.perform(revoke(otherClient, token)).andExpect(status().isOk());
    mvc.perform(introspect(client, token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(true));
    mvc.perform(revoke(client, token)).andExpect(status().isOk());
    mvc.perform(introspect(client, token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));
    mvc.perform(revoke(client, token)).andExpect(status().isOk());
    mvc.perform(introspect(client, token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));
  }

  @Test
  void jwtMachineCredentialHasAtJwtServiceSubjectAndNoOidcIdentityClaims() throws Exception {
    Client client = machineClient(AccessTokenFormat.JWT, true);
    String token = issue(client, "api.read", resource(client));

    SignedJWT jwt = SignedJWT.parse(token);
    var claims = jwt.getJWTClaimsSet();
    assertEquals("at+jwt", jwt.getHeader().getType().toString());
    assertEquals("https://auth.test/auth-server", claims.getIssuer());
    assertEquals(client.getClientId(), claims.getSubject());
    assertEquals(client.getClientId(), claims.getStringClaim("client_id"));
    assertEquals(List.of(resource(client)), claims.getAudience());
    assertEquals("api.read", claims.getStringClaim("scope"));
    assertNotNull(claims.getJWTID());
    assertNull(claims.getStringClaim("email"));
    assertNull(claims.getStringClaim("roles"));
    assertNull(claims.getStringClaim("auth_time"));

    mvc.perform(introspect(client, token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(true))
        .andExpect(jsonPath("$.sub").value(client.getClientId()))
        .andExpect(jsonPath("$.roles").doesNotExist())
        .andExpect(jsonPath("$.email").doesNotExist());
  }

  @Test
  void applicationFormatPolicyIsInheritedByMachineClient() throws Exception {
    Client client = machineClient(AccessTokenFormat.INHERIT, true);
    String appCode = "MACHINE-" + client.getClientId().substring("machine-".length());
    jdbc.update(
        "update oidc_app set access_token_format = 'JWT' where code = ?",
        appCode);

    String token = issue(client, "api.read", null);
    assertEquals(
        AccessTokenFormat.JWT,
        serviceTokens.findByAccessToken(TokenDigests.digest(token)).orElseThrow()
            .getAccessTokenFormat());
    assertEquals("at+jwt", SignedJWT.parse(token).getHeader().getType().toString());
  }

  @Test
  void acceptsConfidentialClientSecretBasicAtTheTokenEndpoint() throws Exception {
    Client client = machineClient(AccessTokenFormat.OPAQUE, true);
    MvcResult result =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .header("Authorization", basic(client))
                    .param("grant_type", "client_credentials")
                    .param("scope", "api.read"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token_type").value("Bearer"))
            .andReturn();
    String token =
        com.jayway.jsonpath.JsonPath.read(
            result.getResponse().getContentAsString(), "$.access_token");
    assertTrue(TokenDigests.isCredential(token));
  }

  @Test
  void privateKeyJwtAuthenticatesClientCredentialsAndKeepsServiceTokenActiveWithoutASecret()
      throws Exception {
    Client client = machineClient(AccessTokenFormat.OPAQUE, true);
    RSAKey signingKey = new RSAKeyGenerator(2048).keyID("machine-signing-key").generate();
    client.setTokenEndpointAuthMethod("private_key_jwt");
    client.setTokenEndpointAuthSigningAlg("RS256");
    client.setClientJwks(new JWKSet(signingKey.toPublicJWK()).toString());
    client.setClientSecretHash(null);
    client = clients.saveAndFlush(client);

    Instant now = Instant.now();
    SignedJWT assertion =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(signingKey.getKeyID())
                .type(new JOSEObjectType("JWT"))
                .build(),
            new JWTClaimsSet.Builder()
                .issuer(client.getClientId())
                .subject(client.getClientId())
                .audience(jwtService.getIssuer() + Constants.AuthServer.TOKEN)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(120)))
                .jwtID(UUID.randomUUID().toString())
                .build());
    assertion.sign(new RSASSASigner(signingKey));

    MvcResult result =
        mvc.perform(
                post("/auth-server/token")
                    .contextPath("/auth-server")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("grant_type", "client_credentials")
                    .param("client_id", client.getClientId())
                    .param("client_assertion_type", ClientAuthenticationService.JWT_BEARER_ASSERTION_TYPE)
                    .param("client_assertion", assertion.serialize())
                    .param("scope", "api.read"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.scope").value("api.read"))
            .andReturn();
    String token =
        com.jayway.jsonpath.JsonPath.read(
            result.getResponse().getContentAsString(), "$.access_token");

    assertTrue(tokenIntrospection.introspect(token, "access_token").active());
    assertNull(clients.findById(client.getClientId()).orElseThrow().getClientSecretHash());
  }

  @Test
  void grantScopesAndExplicitlyAssignedAudienceAreEnforced() throws Exception {
    Client noGrant = machineClient(AccessTokenFormat.OPAQUE, false);
    mvc.perform(issueRequest(noGrant, "api.read", null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("unauthorized_client"));

    Client client = machineClient(AccessTokenFormat.OPAQUE, true);
    mvc.perform(issueRequest(client, null, null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_scope"));
    mvc.perform(issueRequest(client, "", null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_scope"));
    mvc.perform(issueRequest(client, "api.unknown", null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_scope"));
    mvc.perform(issueRequest(client, "api.read", null).param("scope", "api.read", "api.write"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
    mvc.perform(issueRequest(client, "openid", null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_scope"));
    mvc.perform(issueRequest(client, "offline_access", null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_scope"));
    mvc.perform(issueRequest(client, "api.read", "https://other.test/api"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));
    mvc.perform(
            issueRequest(client, "api.read", resource(client))
                .param("resource", resource(client), "another-resource"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_request"));
    for (String invalidResource :
        List.of("", "/api", "https://api.example.test/#fragment", "https://api.example.test/%ZZ")) {
      mvc.perform(issueRequest(client, "api.read", invalidResource))
          .andExpect(status().isBadRequest())
          .andExpect(jsonPath("$.error").value("invalid_target"));
    }

    Client noAudience = machineClient(AccessTokenFormat.OPAQUE, true, false);
    mvc.perform(issueRequest(noAudience, "api.read", null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));

    Client publicClient = machineClient(AccessTokenFormat.OPAQUE, true);
    publicClient.setConfidential(false);
    publicClient.setClientSecretHash(null);
    clients.save(publicClient);
    mvc.perform(issueRequest(publicClient, "api.read", null))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.error").value("invalid_client"));
  }

  @Test
  void removingMachinePermissionInvalidatesPreviouslyIssuedCredential() throws Exception {
    Client client = machineClient(AccessTokenFormat.OPAQUE, true);
    String token = issue(client, "api.read", null);
    mvc.perform(introspect(client, token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(true));

    jdbc.update("delete from oidc_client_scope where client_id = ?", client.getClientId());

    mvc.perform(introspect(client, token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));
  }

  @Test
  void currentClientGrantAudienceSecretAndExpiryAreRecheckedDuringIntrospection()
      throws Exception {
    Client noGrant = machineClient(AccessTokenFormat.OPAQUE, true);
    String grantToken = issue(noGrant, "api.read", null);
    jdbc.update(
        "delete from oidc_client_grant where client_id = ? and grant_type = 'client_credentials'",
        noGrant.getClientId());
    mvc.perform(introspect(noGrant, grantToken))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));

    Client noAudience = machineClient(AccessTokenFormat.OPAQUE, true);
    String audienceToken = issue(noAudience, "api.read", null);
    jdbc.update(
        "delete from oidc_client_audience where client_id = ?", noAudience.getClientId());
    mvc.perform(introspect(noAudience, audienceToken))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));

    Client publicClient = machineClient(AccessTokenFormat.OPAQUE, true);
    String publicToken = issue(publicClient, "api.read", null);
    jdbc.update(
        "update oidc_client set confidential = false where client_id = ?",
        publicClient.getClientId());
    assertFalse(tokenIntrospection.introspect(publicToken, "access_token").active());

    Client noSecret = machineClient(AccessTokenFormat.OPAQUE, true);
    String noSecretToken = issue(noSecret, "api.read", null);
    jdbc.update(
        "update oidc_client set client_secret_hash = null where client_id = ?",
        noSecret.getClientId());
    assertFalse(tokenIntrospection.introspect(noSecretToken, "access_token").active());

    Client expired = machineClient(AccessTokenFormat.OPAQUE, true);
    String expiredToken = issue(expired, "api.read", null);
    ServiceAccessToken persisted =
        serviceTokens.findByAccessToken(TokenDigests.digest(expiredToken)).orElseThrow();
    jdbc.update(
        "update oidc_service_access_token set expires_at = ? where id = ?",
        java.sql.Timestamp.from(java.time.Instant.EPOCH),
        persisted.getId());
    mvc.perform(introspect(expired, expiredToken))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.active").value(false));
  }

  @Test
  void resourceParameterSelectsOneOfMultipleExplicitlyAssignedAudiences() throws Exception {
    Client client = machineClient(AccessTokenFormat.OPAQUE, true);
    String suffix = client.getClientId().substring("machine-".length());
    String extraResource = "https://extra-api.example.test/" + suffix;
    App app = apps.findByCode("MACHINE-" + suffix).orElseThrow();
    Audience extra = new Audience();
    extra.setApp(app);
    extra.setAud(extraResource);
    extra = audiences.save(extra);
    ClientAudience binding = new ClientAudience();
    binding.setId(new ClientAudienceId(client.getClientId(), extra.getId()));
    binding.setClient(client);
    binding.setAudience(extra);
    clientAudiences.saveAndFlush(binding);

    mvc.perform(issueRequest(client, "api.read", null))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_target"));
    String token = issue(client, "api.read", extraResource);
    assertEquals(
        extraResource,
        serviceTokens.findByAccessToken(TokenDigests.digest(token)).orElseThrow().getAudience());
  }

  @Test
  void deletingMachineClientRemovesItsIssuedCredentials() throws Exception {
    Client client = machineClient(AccessTokenFormat.OPAQUE, true);
    String token = issue(client, "api.read", null);
    String digest = TokenDigests.digest(token);

    adminApps.deleteClient(client.getClientId());

    assertFalse(clients.existsById(client.getClientId()));
    assertTrue(serviceTokens.findByAccessToken(digest).isEmpty());
    assertFalse(tokenIntrospection.introspect(token, "access_token").active());
  }

  private Client machineClient(AccessTokenFormat format, boolean grantEnabled) {
    return machineClient(format, grantEnabled, true);
  }

  private Client machineClient(
      AccessTokenFormat format, boolean grantEnabled, boolean assignAudience) {
    String suffix = UUID.randomUUID().toString();
    App app = new App();
    app.setCode("MACHINE-" + suffix);
    app.setName("Machine client test");
    app = apps.save(app);

    Audience audience = null;
    if (assignAudience) {
      audience = new Audience();
      audience.setApp(app);
      audience.setAud("https://machine-api.example.test/" + suffix);
      audience = audiences.save(audience);
    }

    Client client = new Client("machine-" + suffix);
    client.setApp(app);
    client.setConfidential(true);
    client.setClientSecretHash(passwords.encode(SECRET));
    client.setAccessTokenFormat(format);
    client.setAccessTokenTtl(300);
    if (grantEnabled) allowClientCredentials(client);
    for (String scope : List.of("api.read", "api.write", "openid", "offline_access")) {
      ClientScope allowed = new ClientScope();
      allowed.setClient(client);
      allowed.setScope(scope);
      client.getAllowedScopes().add(allowed);
    }
    client = clients.saveAndFlush(client);

    if (audience != null) {
      ClientAudience binding = new ClientAudience();
      binding.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
      binding.setClient(client);
      binding.setAudience(audience);
      clientAudiences.saveAndFlush(binding);
    }
    return client;
  }

  private static void allowClientCredentials(Client client) {
    boolean exists =
        client.getAllowedGrantTypes().stream()
            .anyMatch(g -> "client_credentials".equals(g.getGrantType()));
    if (exists) return;
    ClientGrantType grant = new ClientGrantType();
    grant.setClient(client);
    grant.setGrantType("client_credentials");
    client.getAllowedGrantTypes().add(grant);
  }

  private String issue(Client client, String scope, String resource) throws Exception {
    MvcResult result =
        mvc.perform(issueRequest(client, scope, resource))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token_type").value("Bearer"))
            .andExpect(jsonPath("$.scope").value(scope))
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(header().string("Pragma", "no-cache"))
            .andExpect(jsonPath("$.id_token").doesNotExist())
            .andExpect(jsonPath("$.refresh_token").doesNotExist())
            .andReturn();
    return com.jayway.jsonpath.JsonPath.read(
        result.getResponse().getContentAsString(), "$.access_token");
  }

  private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder issueRequest(
      Client client, String scope, String resource) {
    var request =
        post("/auth-server/token")
            .contextPath("/auth-server")
            .contentType(MediaType.APPLICATION_FORM_URLENCODED)
            .header("Authorization", basic(client))
            .param("grant_type", "client_credentials");
    if (scope != null) request.param("scope", scope);
    if (resource != null) request.param("resource", resource);
    return request;
  }

  private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder introspect(
      Client client, String token) {
    return post("/auth-server/introspect")
        .contextPath("/auth-server")
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .header("Authorization", basic(client))
        .param("token", token);
  }

  private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder revoke(
      Client client, String token) {
    return post("/auth-server/revoke")
        .contextPath("/auth-server")
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .header("Authorization", basic(client))
        .param("token", token);
  }

  private static String basic(Client client) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString(
                (client.getClientId() + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
  }

  private static String resource(Client client) {
    return "https://machine-api.example.test/" + client.getClientId().substring("machine-".length());
  }
}
