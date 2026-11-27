package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.ExternalIdentity;
import es.construk.authserver.jpa.entity.IdentityProvider;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.service.FederationService;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.PreAuthContext;
import java.net.URI;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.util.UriComponentsBuilder;

class FederationTest extends BrowserSessionTestSupport {
  static final String ISSUER = "https://idp.example.org";
  static final String SLUG = "corp";

  @Autowired IdentityProviderRepository providers;
  @Autowired ExternalIdentityRepository identities;
  @Autowired SecretEnvelope envelope;
  @Autowired FederationService federation;
  @Autowired tools.jackson.databind.ObjectMapper json;

  RSAKey key;
  Fixture f;
  String subject;

  @BeforeEach
  void idp() throws Exception {
    identities.deleteAll();
    providers.deleteAll();
    key = new RSAKeyGenerator(2048).keyID("k1").generate();
    f = fixture(false);
    subject = "ext-" + UUID.randomUUID();
    var p = new IdentityProvider();
    p.setSlug(SLUG);
    p.setName("Corp");
    p.setIssuer(ISSUER);
    p.setClientId("rp-client");
    p.setClientSecretEnc(envelope.seal("rp-secret", FederationService.secretContext(SLUG)));
    p.setEnabled(true);
    p.getAppCodes().add(f.client().getApp().getCode());
    providers.save(p);
    reset(federationHttp);
    when(federationHttp.getJson(any()))
        .thenAnswer(
            i -> {
              URI uri = i.getArgument(0);
              if (uri.getPath().endsWith("openid-configuration"))
                return Map.<String, Object>of(
                    "issuer", ISSUER,
                    "authorization_endpoint", ISSUER + "/authorize",
                    "token_endpoint", ISSUER + "/token",
                    "jwks_uri", ISSUER + "/jwks");
              return new JWKSet(key.toPublicJWK()).toJSONObject();
            });
    federation.forget(ISSUER);
  }

  void link(String sub) {
    var link = new ExternalIdentity();
    link.setId(UUID.randomUUID().toString());
    link.setIdpSlug(SLUG);
    link.setSubject(sub);
    link.setUserId(f.user().getUserId());
    identities.save(link);
  }

  String idToken(String nonce, String sub, String audience, String issuer, long ttl)
      throws Exception {
    return idToken(nonce, sub, audience, issuer, ttl, null);
  }

  String idToken(
      String nonce, String sub, String audience, String issuer, long ttl, List<String> amr)
      throws Exception {
    var builder =
        new JWTClaimsSet.Builder()
            .issuer(issuer)
            .audience(audience)
            .subject(sub)
            .claim("nonce", nonce)
            .issueTime(new Date())
            .expirationTime(new Date(System.currentTimeMillis() + ttl));
    if (amr != null) builder.claim("amr", amr);
    var claims = builder.build();
    var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims);
    jwt.sign(new RSASSASigner(key));
    return jwt.serialize();
  }

  String page(MockHttpSession browser) throws Exception {
    String location =
        mvc.perform(authorize(f, browser, "login"))
            .andExpect(status().isFound())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    return transactionId(location);
  }

  /** Starts the ceremony and returns the query of the provider authorization URL. */
  Map<String, String> startLogin(MockHttpSession browser, String tx) throws Exception {
    var body =
        mvc.perform(
                post("/auth-server/login/federated/" + SLUG + "/start")
                    .contextPath("/auth-server")
                    .session(browser)
                    .with(csrf())
                    .param("transaction_id", tx))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String url = json.readValue(body, Map.class).get("redirect").toString();
    assertTrue(url.startsWith(ISSUER + "/authorize?"), url);
    var query = UriComponentsBuilder.fromUriString(url).build().getQueryParams().toSingleValueMap();
    assertEquals("S256", query.get("code_challenge_method"));
    assertEquals("code", query.get("response_type"));
    assertEquals("rp-client", query.get("client_id"));
    return query;
  }

  ResultActions callback(MockHttpSession browser, String state, String id) throws Exception {
    when(federationHttp.postForm(any(), any(), any(), any()))
        .thenAnswer(i -> Map.<String, Object>of("id_token", id));
    return mvc.perform(
        get("/auth-server/login/federated/callback")
            .contextPath("/auth-server")
            .session(browser)
            .param("state", state)
            .param("code", "abc"));
  }

  private void finishFederatedAuthorization(MockHttpSession browser, String location)
      throws Exception {
    for (int step = 0; step < 5; step++) {
      if (location == null || location.startsWith("https://client.test/cb")) return;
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
    fail("Federated authorization did not complete: " + location);
  }

  @Test
  void offersOnlyTheProvidersOfTheApplication() throws Exception {
    var browser = new MockHttpSession();
    String tx = page(browser);
    mvc.perform(
            get("/auth-server/login/federated/providers")
                .contextPath("/auth-server")
                .session(browser)
                .param("transaction_id", tx))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].slug").value(SLUG));
    var other = providers.findById(SLUG).orElseThrow();
    other.getAppCodes().clear();
    providers.save(other);
    mvc.perform(
            get("/auth-server/login/federated/providers")
                .contextPath("/auth-server")
                .session(browser)
                .param("transaction_id", tx))
        .andExpect(content().json("[]"));
    mvc.perform(
            post("/auth-server/login/federated/" + SLUG + "/start")
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf())
                .param("transaction_id", tx))
        .andExpect(status().isBadGateway());
    mvc.perform(
            post("/auth-server/login/federated/" + SLUG + "/start")
                .contextPath("/auth-server")
                .with(csrf()))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/auth-server/login/federated/providers").contextPath("/auth-server"))
        .andExpect(content().json("[]"));
  }

  @Test
  void aLinkedIdentitySignsInWithoutClaimingAnySecondFactor() throws Exception {
    link(subject);
    var browser = new MockHttpSession();
    String tx = page(browser);
    var query = startLogin(browser, tx);
    callback(browser, query.get("state"), idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.startsWith("/auth-server/authorize?")));
    assertEquals(List.of("fed"), AuthenticationEvidence.get(browser).methods());
    // The state is single use.
    callback(browser, query.get("state"), idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=")));
  }

  @Test
  void theProvidersSecondFactorNeverCountsEvenWhenAnOldSettingTrustsIt() throws Exception {
    link(subject);
    var amr = List.of("pwd", "mfa");
    // Not trusted (default): the assertion is ignored.
    var browser = new MockHttpSession();
    var query = startLogin(browser, page(browser));
    callback(
            browser,
            query.get("state"),
            idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000, amr))
        .andExpect(status().isFound());
    assertEquals(List.of("fed"), AuthenticationEvidence.get(browser).methods());

    var idp = providers.findById(SLUG).orElseThrow();
    idp.setTrustedMfa(true);
    providers.save(idp);
    federation.forget(ISSUER);

    // Trusted but the token carries no mfa: still nothing.
    var plain = new MockHttpSession();
    query = startLogin(plain, page(plain));
    callback(
            plain,
            query.get("state"),
            idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000, List.of("pwd")))
        .andExpect(status().isFound());
    assertEquals(List.of("fed"), AuthenticationEvidence.get(plain).methods());

    // Trusted (an old row) and asserted: still ignored, the local MFA is always asked.
    var trusted = new MockHttpSession();
    query = startLogin(trusted, page(trusted));
    callback(
            trusted,
            query.get("state"),
            idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000, amr))
        .andExpect(status().isFound());
    assertEquals(List.of("fed"), AuthenticationEvidence.get(trusted).methods());
  }

  @Test
  void anUnlinkedOrBadlyIssuedTokenIsRejectedWithTheSameAnswer() throws Exception {
    link(subject);
    String[][] cases = {
      {"other-subject", "rp-client", ISSUER, "60000", "nonce"},
      {subject, "someone-else", ISSUER, "60000", "nonce"},
      {subject, "rp-client", "https://evil.example.org", "60000", "nonce"},
      {subject, "rp-client", ISSUER, "-600000", "nonce"},
      {subject, "rp-client", ISSUER, "60000", "wrong-nonce"},
    };
    for (var c : cases) {
      var browser = new MockHttpSession();
      String tx = page(browser);
      var query = startLogin(browser, tx);
      String nonce = c[4].equals("nonce") ? query.get("nonce") : c[4];
      callback(browser, query.get("state"), idToken(nonce, c[0], c[1], c[2], Long.parseLong(c[3])))
          .andExpect(status().isFound())
          .andExpect(
              header().string("Location", org.hamcrest.Matchers.endsWith("&error=federated")));
      assertNull(AuthenticationEvidence.get(browser));
    }
  }

  @Test
  void aTamperedSignatureOrUnknownStateFails() throws Exception {
    link(subject);
    var browser = new MockHttpSession();
    String tx = page(browser);
    var query = startLogin(browser, tx);
    String token = idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000);
    String tampered = token.substring(0, token.length() - 4) + "AAAA";
    callback(browser, query.get("state"), tampered).andExpect(status().isFound());
    assertNull(AuthenticationEvidence.get(browser));
    callback(browser, "no-such-state", token)
        .andExpect(status().isFound())
        .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("error=")));
    mvc.perform(
            get("/auth-server/login/federated/callback")
                .contextPath("/auth-server")
                .session(browser)
                .param("error", "access_denied"))
        .andExpect(status().isFound());
    mvc.perform(get("/auth-server/login/federated/callback").contextPath("/auth-server"))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", "/auth-server/login.html?error=session"));
  }

  @Test
  void aSignedInPersonLinksAndUnlinksAnIdentity() throws Exception {
    link(subject);
    var browser = new MockHttpSession();
    String tx = page(browser);
    var query = startLogin(browser, tx);
    var authenticated =
        callback(browser, query.get("state"), idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000))
            .andExpect(status().isFound())
            .andReturn();
    finishFederatedAuthorization(browser, authenticated.getResponse().getRedirectedUrl());

    String second = "ext-" + UUID.randomUUID();
    var body =
        mvc.perform(post("/auth-server/federation/link/" + SLUG).contextPath("/auth-server").session(browser).with(csrf()))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();
    var linkQuery =
        UriComponentsBuilder.fromUriString(json.readValue(body, Map.class).get("redirect").toString())
            .build()
            .getQueryParams()
            .toSingleValueMap();
    callback(browser, linkQuery.get("state"), idToken(linkQuery.get("nonce"), second, "rp-client", ISSUER, 60_000))
        .andExpect(status().isFound())
        .andExpect(header().string("Location", "/auth-server/linked-accounts.html?linked"));
    assertEquals(2, identities.findByUserIdOrderByLinkedAt(f.user().getUserId()).size());

    mvc.perform(get("/auth-server/federation/identities").contextPath("/auth-server").session(browser))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.identities.length()").value(2))
        .andExpect(jsonPath("$.available[0].slug").value(SLUG));
    String id = identities.findByIdpSlugAndSubject(SLUG, second).orElseThrow().getId();
    mvc.perform(delete("/auth-server/federation/identities/" + id).contextPath("/auth-server").session(browser).with(csrf()))
        .andExpect(status().isNoContent());
    mvc.perform(delete("/auth-server/federation/identities/" + id).contextPath("/auth-server").session(browser).with(csrf()))
        .andExpect(status().isNotFound());

    // Another account cannot take over an identity that is already linked.
    var again =
        mvc.perform(post("/auth-server/federation/link/" + SLUG).contextPath("/auth-server").session(browser).with(csrf()))
            .andReturn()
            .getResponse()
            .getContentAsString();
    var q2 =
        UriComponentsBuilder.fromUriString(json.readValue(again, Map.class).get("redirect").toString())
            .build()
            .getQueryParams()
            .toSingleValueMap();
    var other = fixture(false);
    var stolen = new ExternalIdentity();
    stolen.setId(UUID.randomUUID().toString());
    stolen.setIdpSlug(SLUG);
    stolen.setSubject("taken");
    stolen.setUserId(other.user().getUserId());
    identities.save(stolen);
    callback(browser, q2.get("state"), idToken(q2.get("nonce"), "taken", "rp-client", ISSUER, 60_000))
        .andExpect(header().string("Location", "/auth-server/linked-accounts.html?error"));
  }

  @Test
  void linkingNeedsASessionAndAFreshSignIn() throws Exception {
    mvc.perform(post("/auth-server/federation/link/" + SLUG).contextPath("/auth-server").with(csrf()))
        .andExpect(status().isFound());
    mvc.perform(get("/auth-server/federation/identities").contextPath("/auth-server"))
        .andExpect(status().isFound());
  }

  @Test
  void passwordOnlySessionCannotLinkAnIdentityBeforeRequiredMfa() throws Exception {
    link(subject);
    var browser = new MockHttpSession();
    String tx = page(browser);
    var query = startLogin(browser, tx);
    callback(browser, query.get("state"), idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000))
        .andExpect(status().isFound());

    var account = users.findById(f.user().getUserId()).orElseThrow();
    account.setRequireMfa(true);
    users.saveAndFlush(account);
    AuthenticationEvidence.password(browser, account.getSecurityEpoch(), "rp-client");
    mvc.perform(
            post("/auth-server/federation/link/" + SLUG)
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf()))
        .andExpect(status().isForbidden());

    var verifiedAt = java.time.Instant.now();
    var proof =
        new es.construk.authserver.jpa.entity.FactorProof(
            es.construk.authserver.security.FactorProviderRegistry.TOTP_AMR,
            verifiedAt,
            null,
            false,
            "TOTP");
    AuthenticationEvidence.secondFactor(
        browser, es.construk.authserver.security.FactorProviderRegistry.TOTP_AMR, proof);
    mvc.perform(
            post("/auth-server/federation/link/" + SLUG)
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf()))
        .andExpect(status().isOk());
  }

  @Test
  void clientMfaPolicyAndPendingFederatedLoginCannotLinkBeforeSecondFactor() throws Exception {
    link(subject);
    f.client().setRequireMfa(true);
    clients.saveAndFlush(f.client());

    var browser = new MockHttpSession();
    String tx = page(browser);
    var query = startLogin(browser, tx);
    callback(browser, query.get("state"), idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000))
        .andExpect(status().isFound());
    mvc.perform(
            post("/auth-server/federation/link/" + SLUG)
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf()))
        .andExpect(status().isForbidden());

    // Completing the pending browser transaction still does not satisfy the client MFA policy.
    PreAuthContext.clear(browser);
    mvc.perform(
            post("/auth-server/federation/link/" + SLUG)
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf()))
        .andExpect(status().isForbidden());

    var verifiedAt = java.time.Instant.now();
    var proof =
        new es.construk.authserver.jpa.entity.FactorProof(
            es.construk.authserver.security.FactorProviderRegistry.TOTP_AMR,
            verifiedAt,
            null,
            false,
            "TOTP");
    AuthenticationEvidence.secondFactor(
        browser, es.construk.authserver.security.FactorProviderRegistry.TOTP_AMR, proof);
    mvc.perform(
            post("/auth-server/federation/link/" + SLUG)
                .contextPath("/auth-server")
                .session(browser)
                .with(csrf()))
        .andExpect(status().isOk());
  }

  @Test
  void anOldSignInCannotAddAnIdentity() throws Exception {
    link(subject);
    var browser = new MockHttpSession();
    String tx = page(browser);
    var query = startLogin(browser, tx);
    callback(browser, query.get("state"), idToken(query.get("nonce"), subject, "rp-client", ISSUER, 60_000))
        .andExpect(status().isFound());
    browser.setAttribute(
        AuthenticationEvidence.class.getName(),
        new AuthenticationEvidence(java.time.Instant.now().minusSeconds(3600), List.of("fed"), 0));
    mvc.perform(post("/auth-server/federation/link/" + SLUG).contextPath("/auth-server").session(browser).with(csrf()))
        .andExpect(status().isForbidden());
  }

  String logoutToken(String sub) throws Exception {
    var claims =
        new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .audience("rp-client")
            .subject(sub)
            .jwtID(UUID.randomUUID().toString())
            .claim("events", Map.of(FederationService.BACKCHANNEL_EVENT, Map.of()))
            .issueTime(new Date())
            .expirationTime(new Date(System.currentTimeMillis() + 60_000))
            .build();
    var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims);
    jwt.sign(new RSASSASigner(key));
    return jwt.serialize();
  }

  long epoch() {
    return jdbc.queryForObject(
        "select security_epoch from oidc_user where user_id = ?", Long.class, f.user().getUserId());
  }

  @Test
  void theProviderCanEndOurSessionsWithoutACookieOrCsrfToken() throws Exception {
    link(subject);
    var linked = identities.findByIdpSlugAndSubject(SLUG, subject).orElseThrow();
    linked.setLastLoginAt(java.time.Instant.now());
    identities.save(linked);
    long before = epoch();
    mvc.perform(
            post("/auth-server/login/federated/" + SLUG + "/backchannel-logout")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("logout_token", logoutToken(subject)))
        .andExpect(status().isOk())
        .andExpect(header().string("Cache-Control", "no-store"));
    assertEquals(before + 1, epoch());
    // a stranger or a malformed token changes nothing and says so
    mvc.perform(
            post("/auth-server/login/federated/" + SLUG + "/backchannel-logout")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded")
                .param("logout_token", logoutToken("stranger")))
        .andExpect(status().isOk());
    mvc.perform(
            post("/auth-server/login/federated/" + SLUG + "/backchannel-logout")
                .contextPath("/auth-server")
                .contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isBadRequest());
    assertEquals(before + 1, epoch());
  }
}
