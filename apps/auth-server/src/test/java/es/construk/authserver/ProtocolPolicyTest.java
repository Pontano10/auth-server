package es.construk.authserver;

import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.jpa.entity.Token;
import es.construk.authserver.service.AdminSessionService;
import es.construk.authserver.service.JwtService;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;

class ProtocolPolicyTest extends SecurityFlowTestSupport {
  @Autowired AdminSessionService sessions;
  @Autowired JwtService jwtService;
  @Autowired OidcProperties oidcProperties;

  Token stored(Map<String, Object> issued) {
    return tokens
        .findByAccessToken(TokenDigests.digest((String) issued.get("access_token")))
        .orElseThrow();
  }

  void consistentLifetime(Map<String, Object> issued, long seconds, AccessTokenFormat format)
      throws Exception {
    String access = (String) issued.get("access_token");
    var token = stored(issued);
    assertEquals(seconds, ((Number) issued.get("expires_in")).longValue());
    assertEquals(
        seconds, token.getExpiresAt().getEpochSecond() - token.getCreatedAt().getEpochSecond());
    assertEquals(token.getExpiresAt(), tokenIntrospection.introspect(access, "access_token").exp());
    assertEquals(format, token.getAccessTokenFormat());
    assertFalse(((String) issued.get("refresh_token")).contains("."));
    var identity = SignedJWT.parse((String) issued.get("id_token")).getJWTClaimsSet();
    assertEquals(
        900,
        identity.getExpirationTime().toInstant().getEpochSecond()
            - identity.getIssueTime().toInstant().getEpochSecond(),
        "The access cap must not change ID token lifetime");
    if (format == AccessTokenFormat.JWT) {
      var jwt = SignedJWT.parse(access);
      assertTrue(verify(jwt));
      assertEquals("at+jwt", jwt.getHeader().getType().toString());
      assertEquals(
          token.getExpiresAt().getEpochSecond(),
          jwt.getJWTClaimsSet().getExpirationTime().toInstant().getEpochSecond());
      assertEquals(
          seconds,
          jwt.getJWTClaimsSet().getExpirationTime().toInstant().getEpochSecond()
              - jwt.getJWTClaimsSet().getIssueTime().toInstant().getEpochSecond());
    } else assertFalse(access.contains("."));
  }

  boolean verify(SignedJWT jwt) throws Exception {
    var key = JWKSet.parse(jwtService.publicJwks()).getKeyByKeyId(jwt.getHeader().getKeyID());
    JWSVerifier verifier =
        key instanceof RSAKey rsa
            ? new RSASSAVerifier(rsa.toRSAPublicKey())
            : new ECDSAVerifier(((ECKey) key).toECPublicKey());
    return jwt.verify(verifier);
  }

  @ParameterizedTest
  @CsvSource({"OPAQUE,1200,1200", "JWT,1200,300", "JWT,60,60"})
  void codeAndRefreshShareTheEffectiveLifetimeAndImmediateOnlineRevocation(
      AccessTokenFormat format, long requested, long effective) throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(format);
    f.client().setAccessTokenTtl(requested);
    clients.save(f.client());
    var issued = exchange(f);
    consistentLifetime(issued, effective, format);
    var renewed =
        tokenService.exchangeRefreshToken(
            null, (String) issued.get("refresh_token"), f.client().getClientId(), null);
    consistentLifetime(renewed, effective, format);
    assertEquals(stored(issued).getRefreshExpiresAt(), stored(renewed).getRefreshExpiresAt());
    String access = (String) renewed.get("access_token");
    mvc.perform(get("/userinfo").header("Authorization", "Bearer " + access))
        .andExpect(status().isOk());
    sessions.revokeSession(f.user().getUserId(), stored(renewed).getFamilyId());
    assertFalse(tokenIntrospection.introspect(access, "access_token").active());
    mvc.perform(get("/userinfo").header("Authorization", "Bearer " + access))
        .andExpect(status().isUnauthorized());
    assertThrows(
        OAuthJsonException.class,
        () ->
            tokenService.exchangeRefreshToken(
                null, (String) renewed.get("refresh_token"), f.client().getClientId(), null));
    if (format == AccessTokenFormat.JWT) {
      var jwt = SignedJWT.parse(access);
      assertTrue(
          verify(jwt),
          "Revocation cannot change a self-contained signature at the resource server");
      assertTrue(jwt.getJWTClaimsSet().getExpirationTime().toInstant().isAfter(Instant.now()));
    }
  }

  @Test
  void formatChangeAppliesOnRefreshWithoutExtendingTheAbsoluteRefreshDeadline() throws Exception {
    var f = fixture(false);
    f.client().setAccessTokenFormat(AccessTokenFormat.OPAQUE);
    f.client().setAccessTokenTtl(1200);
    clients.save(f.client());
    var issued = exchange(f);
    var deadline = stored(issued).getRefreshExpiresAt();
    for (var format : new AccessTokenFormat[] {AccessTokenFormat.JWT, AccessTokenFormat.OPAQUE}) {
      f.client().setAccessTokenFormat(format);
      clients.save(f.client());
      issued =
          tokenService.exchangeRefreshToken(
              null, (String) issued.get("refresh_token"), f.client().getClientId(), null);
      consistentLifetime(issued, format == AccessTokenFormat.JWT ? 300 : 1200, format);
      assertEquals(deadline, stored(issued).getRefreshExpiresAt());
    }
  }

  @Test
      void discoveryDeclaresImplementedAuthorizationAndClientCredentialGrants()
      throws Exception {
    var subjectTypes =
        oidcProperties.supportsPairwiseSubjects()
            ? contains("public", "pairwise")
            : contains("public");
    mvc.perform(get("/.well-known/openid-configuration"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.issuer").value("https://auth.test/auth-server"))
        .andExpect(jsonPath("$.response_types_supported").value(contains("code")))
        .andExpect(jsonPath("$.response_modes_supported").value(contains("query")))
        .andExpect(
            jsonPath("$.grant_types_supported")
                .value(
                    contains(
                        "authorization_code",
                        "refresh_token",
                        "client_credentials",
                        "urn:ietf:params:oauth:grant-type:token-exchange")))
        .andExpect(jsonPath("$.code_challenge_methods_supported").value(contains("S256")))
        .andExpect(jsonPath("$.subject_types_supported").value(subjectTypes))
        .andExpect(jsonPath("$.request_parameter_supported").value(false))
        .andExpect(jsonPath("$.request_uri_parameter_supported").value(false))
        .andExpect(jsonPath("$.claims_parameter_supported").value(true))
        .andExpect(
            jsonPath("$.pushed_authorization_request_endpoint")
                .value("https://auth.test/auth-server/par"))
        .andExpect(jsonPath("$.require_pushed_authorization_requests").value(false))
        .andExpect(jsonPath("$.backchannel_logout_supported").value(true))
        .andExpect(jsonPath("$.backchannel_logout_session_supported").value(true))
        .andExpect(jsonPath("$.registration_endpoint").doesNotExist())
        .andExpect(jsonPath("$.dpop_signing_alg_values_supported").value(hasItem("ES256")));
  }
}
