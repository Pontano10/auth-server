package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.service.DpopProofService.Proofs;
import es.construk.authserver.util.TokenDigests;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** DPoP (RFC 9449, ASVS 10.4.14): binding at the token endpoint and use at /userinfo. */
class DpopFlowTest extends SecurityFlowTestSupport {
  private static final String TOKEN_URI = "https://auth.test/auth-server/token";
  private static final String USERINFO_URI = "https://auth.test/auth-server/userinfo";

  @Test
  void requiredClientGetsBoundTokensAndMustKeepItsKey() throws Exception {
    Fixture f = dpopFixture(true);
    ECKey key = newKey();

    // Without a proof the client is refused, and the code stays usable.
    mvc.perform(codeRequest(f)).andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_dpop_proof"));

    String body =
        mvc.perform(codeRequest(f).header("DPoP", proof(key, "POST", TOKEN_URI, null)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token_type").value("DPoP"))
            .andReturn().getResponse().getContentAsString();
    String access = JsonPath.read(body, "$.access_token");
    String refresh = JsonPath.read(body, "$.refresh_token");
    String jkt = key.computeThumbprint().toString();
    var stored = tokens.findByAccessToken(TokenDigests.digest(access)).orElseThrow();
    assertEquals(jkt, stored.getDpopJkt());
    assertEquals("DPoP", stored.getTokenType());
    var introspected = tokenIntrospection.introspect(access, "access_token");
    assertEquals(Map.of("jkt", jkt), introspected.claims().get("cnf"));
    assertEquals("DPoP", introspected.tokenType());

    // A bound token is not a bearer token.
    mvc.perform(get("/auth-server/userinfo").contextPath("/auth-server")
            .header("Authorization", "Bearer " + access))
        .andExpect(status().isUnauthorized());
    // With its proof it works once; the same proof cannot be replayed.
    String userinfoProof = proof(key, "GET", USERINFO_URI, access);
    mvc.perform(userinfo(access, userinfoProof)).andExpect(status().isOk())
        .andExpect(jsonPath("$.sub").exists());
    mvc.perform(userinfo(access, userinfoProof)).andExpect(status().isUnauthorized());
    // A proof made with another key is refused.
    mvc.perform(userinfo(access, proof(newKey(), "GET", USERINFO_URI, access)))
        .andExpect(status().isUnauthorized());

    // The public client's refresh token stays bound to the same key.
    mvc.perform(refreshRequest(f, refresh)).andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_dpop_proof"));
    mvc.perform(refreshRequest(f, refresh).header("DPoP", proof(newKey(), "POST", TOKEN_URI, null)))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_dpop_proof"));
    String refreshed =
        mvc.perform(refreshRequest(f, refresh).header("DPoP", proof(key, "POST", TOKEN_URI, null)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token_type").value("DPoP"))
            .andReturn().getResponse().getContentAsString();
    String newAccess = JsonPath.read(refreshed, "$.access_token");
    assertEquals(jkt, tokens.findByAccessToken(TokenDigests.digest(newAccess)).orElseThrow().getDpopJkt());
  }

  @Test
  void proofsAreSingleUseAndBoundToTheTokenEndpoint() throws Exception {
    Fixture f = dpopFixture(true);
    ECKey key = newKey();
    mvc.perform(codeRequest(f).header("DPoP", proof(key, "POST", "https://evil.test/token", null)))
        .andExpect(status().isBadRequest());
    mvc.perform(codeRequest(f).header("DPoP", proof(key, "GET", TOKEN_URI, null)))
        .andExpect(status().isBadRequest());
    mvc.perform(codeRequest(f).header("DPoP", "not-a-jwt")).andExpect(status().isBadRequest());
    mvc.perform(codeRequest(f).header("DPoP", proof(key, "POST", TOKEN_URI, null, Instant.now().minusSeconds(600))))
        .andExpect(status().isBadRequest());
    String once = proof(key, "POST", TOKEN_URI, null);
    mvc.perform(codeRequest(f).header("DPoP", once).header("DPoP", proof(key, "POST", TOKEN_URI, null)))
        .andExpect(status().isBadRequest());
    mvc.perform(codeRequest(f).header("DPoP", once)).andExpect(status().isOk());
    Fixture other = dpopFixture(true);
    mvc.perform(codeRequest(other).header("DPoP", once))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("invalid_dpop_proof"));
  }

  @Test
  void clientWithoutTheSettingKeepsBearerTokensAndIgnoresTheHeader() throws Exception {
    Fixture f = dpopFixture(false);
    String body =
        mvc.perform(codeRequest(f).header("DPoP", "ignored"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token_type").value("Bearer"))
            .andReturn().getResponse().getContentAsString();
    String access = JsonPath.read(body, "$.access_token");
    assertNull(tokens.findByAccessToken(TokenDigests.digest(access)).orElseThrow().getDpopJkt());
    mvc.perform(get("/auth-server/userinfo").contextPath("/auth-server")
            .header("Authorization", "Bearer " + access))
        .andExpect(status().isOk());
    // An unbound token sent with the DPoP scheme is refused.
    mvc.perform(userinfo(access, proof(newKey(), "GET", USERINFO_URI, access)))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void discoveryAnnouncesDpopAlgorithms() throws Exception {
    mvc.perform(get("/auth-server/.well-known/openid-configuration").contextPath("/auth-server"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.dpop_signing_alg_values_supported[0]").value("ES256"));
  }

  @Test
  void confidentialClientBindsEachAccessTokenToTheCurrentProof() throws Exception {
    Fixture f = fixture(true);
    Client client = clients.findById(f.client().getClientId()).orElseThrow();
    client.setDpopBoundAccessTokens(true);
    clients.saveAndFlush(client);
    ECKey key = newKey();
    var body =
        tokenService.exchangeCodeForTokens(
            clientAuthorization(client, "client-secret"), f.code(), "https://client.test/cb",
            client.getClientId(), null, null, null, f.verifier(), null,
            proofs(proof(key, "POST", TOKEN_URI, null)));
    assertEquals("DPoP", body.get("token_type"));
    String refresh = (String) body.get("refresh_token");
    assertEquals("invalid_dpop_proof", error(() -> refresh(client, refresh, Proofs.none())));
    // The refresh token of a confidential client is bound to its authentication, not to a key.
    ECKey next = newKey();
    var rotated = refresh(client, refresh, proofs(proof(next, "POST", TOKEN_URI, null)));
    assertEquals(
        next.computeThumbprint().toString(),
        tokens.findByAccessToken(TokenDigests.digest((String) rotated.get("access_token")))
            .orElseThrow().getDpopJkt());
  }

  @Test
  void aBoundSubjectTokenIsOnlyExchangedByTheHolderOfItsKey() throws Exception {
    Fixture f = fixture(true);
    Client client = f.client();
    client.setDpopBoundAccessTokens(true);
    var g = new es.construk.authserver.jpa.entity.client.ClientGrantType();
    g.setClient(client);
    g.setGrantType(es.construk.authserver.service.TokenService.TOKEN_EXCHANGE_GRANT);
    client.getAllowedGrantTypes().add(g);
    client = clients.saveAndFlush(client);
    var target = new es.construk.authserver.jpa.entity.Audience();
    target.setApp(client.getApp());
    target.setAud("https://api-" + client.getClientId() + ".test");
    target = audiences.save(target);
    var binding = new es.construk.authserver.jpa.entity.ClientAudience();
    binding.setId(new es.construk.authserver.jpa.entity.ClientAudienceId(client.getClientId(), target.getId()));
    binding.setClient(client);
    binding.setAudience(target);
    clientAudiences.saveAndFlush(binding);
    ECKey key = newKey();
    String subject =
        (String) tokenService.exchangeCodeForTokens(
                clientAuthorization(client, "client-secret"), f.code(), "https://client.test/cb",
                client.getClientId(), null, null, null, f.verifier(), null,
                proofs(proof(key, "POST", TOKEN_URI, null)))
            .get("access_token");
    String aud = target.getAud();
    // Even with the setting off, the bound subject token keeps asking for its key.
    client.setDpopBoundAccessTokens(false);
    Client off = clients.saveAndFlush(client);
    assertEquals("invalid_dpop_proof", error(() -> swap(off, subject, aud, Proofs.none())));
    assertEquals("invalid_dpop_proof",
        error(() -> swap(off, subject, aud, proofs(unchecked(() -> proof(newKey(), "POST", TOKEN_URI, null))))));
    var issued = swap(off, subject, aud, proofs(proof(key, "POST", TOKEN_URI, null)));
    assertEquals("DPoP", issued.get("token_type"));
  }

  @Test
  void machineTokensCarryTheKeyInTheirClaims() throws Exception {
    Fixture f = fixture(true);
    Client client = f.client();
    client.setDpopBoundAccessTokens(true);
    client.setAccessTokenFormat(es.construk.authserver.data.internal.AccessTokenFormat.JWT);
    var g = new es.construk.authserver.jpa.entity.client.ClientGrantType();
    g.setClient(client);
    g.setGrantType("client_credentials");
    client.getAllowedGrantTypes().add(g);
    var api = new es.construk.authserver.jpa.entity.client.ClientScope();
    api.setClient(client);
    api.setScope("api.read");
    client.getAllowedScopes().add(api);
    client = clients.saveAndFlush(client);
    var target = new es.construk.authserver.jpa.entity.Audience();
    target.setApp(client.getApp());
    target.setAud("https://machine-" + client.getClientId() + ".test");
    target = audiences.save(target);
    var binding = new es.construk.authserver.jpa.entity.ClientAudience();
    binding.setId(new es.construk.authserver.jpa.entity.ClientAudienceId(client.getClientId(), target.getId()));
    binding.setClient(client);
    binding.setAudience(target);
    clientAudiences.saveAndFlush(binding);
    ECKey key = newKey();
    var body =
        tokenService.issueClientCredentials(
            clientAuthorization(client, "client-secret"), client.getClientId(), null, null, null,
            "api.read", target.getAud(), proofs(proof(key, "POST", TOKEN_URI, null)));
    assertEquals("DPoP", body.get("token_type"));
    var claims = SignedJWT.parse((String) body.get("access_token")).getJWTClaimsSet();
    assertEquals(key.computeThumbprint().toString(), claims.getJSONObjectClaim("cnf").get("jkt"));
    var introspected = tokenIntrospection.introspect((String) body.get("access_token"), "access_token");
    assertEquals(Map.of("jkt", key.computeThumbprint().toString()), introspected.claims().get("cnf"));
    // The internal resource server never takes it as a bearer token.
    assertThrows(RuntimeException.class, () -> introspector.introspect((String) body.get("access_token")));
  }

  private Map<String, Object> refresh(Client client, String refresh, Proofs proofs) {
    return tokenService.exchangeRefreshToken(
        clientAuthorization(client, "client-secret"), refresh, client.getClientId(), null, null,
        null, null, null, proofs);
  }

  private Map<String, Object> swap(Client client, String subject, String aud, Proofs proofs) {
    return tokenService.exchangeToken(
        clientAuthorization(client, "client-secret"), client.getClientId(), null, null, null,
        subject, es.construk.authserver.service.TokenService.ACCESS_TOKEN_TYPE, null, null, aud,
        null, proofs);
  }

  private static Proofs proofs(String proof) {
    return new Proofs(java.util.List.of(proof));
  }

  private static String error(java.util.function.Supplier<?> call) {
    return assertThrows(es.construk.authserver.exception.OAuthJsonException.class, call::get)
        .getCode();
  }

  interface Call { String get() throws Exception; }

  private static String unchecked(Call call) {
    try {
      return call.get();
    } catch (Exception ex) {
      throw new IllegalStateException(ex);
    }
  }

  private Fixture dpopFixture(boolean required) throws Exception {
    Fixture f = fixture(false);
    Client client = clients.findById(f.client().getClientId()).orElseThrow();
    client.setDpopBoundAccessTokens(required);
    clients.saveAndFlush(client);
    return f;
  }

  private MockHttpServletRequestBuilder codeRequest(Fixture f) {
    return post("/auth-server/token").contextPath("/auth-server")
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .param("grant_type", "authorization_code")
        .param("code", f.code())
        .param("redirect_uri", "https://client.test/cb")
        .param("client_id", f.client().getClientId())
        .param("code_verifier", f.verifier());
  }

  private MockHttpServletRequestBuilder refreshRequest(Fixture f, String refresh) {
    return post("/auth-server/token").contextPath("/auth-server")
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .param("grant_type", "refresh_token")
        .param("refresh_token", refresh)
        .param("client_id", f.client().getClientId());
  }

  private MockHttpServletRequestBuilder userinfo(String access, String proof) {
    return get("/auth-server/userinfo").contextPath("/auth-server")
        .header("Authorization", "DPoP " + access)
        .header("DPoP", proof);
  }

  static ECKey newKey() throws Exception {
    return new ECKeyGenerator(Curve.P_256).keyID(UUID.randomUUID().toString()).generate();
  }

  static String proof(ECKey key, String method, String uri, String accessToken) throws Exception {
    return proof(key, method, uri, accessToken, Instant.now());
  }

  static String proof(ECKey key, String method, String uri, String accessToken, Instant iat)
      throws Exception {
    var claims = new JWTClaimsSet.Builder()
        .jwtID(UUID.randomUUID().toString())
        .claim("htm", method)
        .claim("htu", uri)
        .issueTime(Date.from(iat));
    if (accessToken != null)
      claims.claim("ath", Base64.getUrlEncoder().withoutPadding().encodeToString(
          MessageDigest.getInstance("SHA-256").digest(accessToken.getBytes(StandardCharsets.US_ASCII))));
    SignedJWT jwt = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(new JOSEObjectType("dpop+jwt"))
            .jwk(key.toPublicJWK())
            .build(),
        claims.build());
    jwt.sign(new ECDSASigner(key));
    return jwt.serialize();
  }
}
