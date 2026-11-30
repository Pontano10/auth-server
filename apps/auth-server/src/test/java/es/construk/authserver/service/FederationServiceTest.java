package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ExternalIdentity;
import es.construk.authserver.jpa.entity.IdentityProvider;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.security.SecretEnvelope;
import java.net.URI;
import java.util.*;
import java.util.function.Consumer;
import org.junit.jupiter.api.*;
import org.mockito.ArgumentMatchers;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.util.ReflectionTestUtils;

class FederationServiceTest {
  static final String ISSUER = "https://idp.example.org";
  IdentityProviderRepository providers = mock(IdentityProviderRepository.class);
  ExternalIdentityRepository identities = mock(ExternalIdentityRepository.class);
  ClientRepository clients = mock(ClientRepository.class);
  UserRepository users = mock(UserRepository.class);
  AccountSecurityService accounts = mock(AccountSecurityService.class);
  PrivilegedAccounts privileged = mock(PrivilegedAccounts.class);
  SecretEnvelope envelope = mock(SecretEnvelope.class);
  FederationHttp http = mock(FederationHttp.class);
  AuditLogService audit = mock(AuditLogService.class);
  AuthorizationRevocationService revocations = mock(AuthorizationRevocationService.class);
  FederatedLogoutReplayStore logoutEvents = mock(FederatedLogoutReplayStore.class);
  org.springframework.security.crypto.password.PasswordEncoder encoder =
      mock(org.springframework.security.crypto.password.PasswordEncoder.class);
  FederationService service =
      new FederationService(
          providers, identities, LoginMethodsTestSupport.over(null, null, providers, clients), users, accounts, privileged, envelope, http, audit, encoder,
          revocations, logoutEvents);
  IdentityProvider idp = new IdentityProvider();
  RSAKey rsa;
  ECKey ec;
  Map<String, Object> keySet;
  Map<String, Object> discovery;
  User user = mock(User.class);

  @BeforeEach
  void setUp() throws Exception {
    when(logoutEvents.record(any(), any(), any(), any(), any())).thenReturn(true);
    ReflectionTestUtils.setField(service, "issuer", "https://op.example.org/auth/");
    rsa = new RSAKeyGenerator(2048).keyID("r1").generate();
    ec = new ECKeyGenerator(Curve.P_256).keyID("e1").generate();
    keySet = new JWKSet(List.of(rsa.toPublicJWK(), ec.toPublicJWK())).toJSONObject();
    idp.setSlug("corp");
    idp.setName("Corp");
    idp.setIssuer(ISSUER);
    idp.setClientId("rp");
    idp.setClientSecretEnc("sealed");
    idp.setEnabled(true);
    idp.getAppCodes().add("APP");
    discovery =
        new HashMap<>(
            Map.of(
                "issuer", ISSUER,
                "authorization_endpoint", ISSUER + "/authorize",
                "token_endpoint", ISSUER + "/token",
                "jwks_uri", ISSUER + "/jwks"));
    when(http.getJson(any()))
        .thenAnswer(i -> ((URI) i.getArgument(0)).getPath().endsWith("/jwks") ? keySet : discovery);
    when(providers.findById("corp")).thenReturn(Optional.of(idp));
    when(providers.findByEnabledTrueOrderByName()).thenReturn(List.of(idp));
    when(providers.findAll()).thenReturn(List.of(idp));
    var app = new App();
    app.setCode("APP");
    var client = new Client("c1");
    client.setApp(app);
    when(clients.findById("c1")).thenReturn(Optional.of(client));
    when(envelope.open(any(), any())).thenReturn("secret");
    when(user.getUserId()).thenReturn("u1");
    when(user.isEnabled()).thenReturn(true);
    when(users.findById("u1")).thenReturn(Optional.of(user));
    when(accounts.isMfaAllowed("u1", "c1")).thenReturn(true);
  }

  String token(JWSAlgorithm alg, String kid, Consumer<JWTClaimsSet.Builder> tweak) throws Exception {
    var claims =
        new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .audience("rp")
            .subject("sub-1")
            .claim("nonce", "n1")
            .issueTime(new Date())
            .expirationTime(new Date(System.currentTimeMillis() + 60_000));
    tweak.accept(claims);
    var header = new JWSHeader.Builder(alg);
    if (kid != null) header.keyID(kid);
    var jwt = new SignedJWT(header.build(), claims.build());
    jwt.sign(alg.equals(JWSAlgorithm.ES256) ? new ECDSASigner(ec) : new RSASSASigner(rsa));
    return jwt.serialize();
  }

  void invalid(String jwt) {
    assertThrows(
        IllegalArgumentException.class, () -> service.validate(idp, discovery, jwt, "n1"));
  }

  @Test
  void acceptsAValidRsaOrEcToken() throws Exception {
    assertEquals("sub-1", service.validate(idp, discovery, token(JWSAlgorithm.RS256, "r1", c -> {}), "n1").getSubject());
    assertEquals("sub-1", service.validate(idp, discovery, token(JWSAlgorithm.ES256, "e1", c -> {}), "n1").getSubject());
    keySet = new JWKSet(rsa.toPublicJWK()).toJSONObject();
    assertEquals("sub-1", service.validate(idp, discovery, token(JWSAlgorithm.RS256, null, c -> {}), "n1").getSubject());
    assertEquals(
        "sub-1",
        service.validate(idp, discovery, token(JWSAlgorithm.RS256, "r1", c -> c.audience(List.of("rp", "other")).claim("azp", "rp")), "n1").getSubject());
  }

  @Test
  void rejectsEveryDeviationFromTheProfile() throws Exception {
    invalid(token(JWSAlgorithm.RS384, "r1", c -> {}));
    invalid(token(JWSAlgorithm.RS256, null, c -> {})); // two keys and no kid
    invalid(token(JWSAlgorithm.RS256, "unknown", c -> {}));
    // an EC key advertised under the RSA key id cannot verify an RS256 token
    keySet = new JWKSet(new ECKey.Builder(ec.toPublicJWK()).keyID("r1").build()).toJSONObject();
    invalid(token(JWSAlgorithm.RS256, "r1", c -> {}));
    var other = new RSAKeyGenerator(2048).keyID("r1").generate();
    keySet = new JWKSet(other.toPublicJWK()).toJSONObject();
    invalid(token(JWSAlgorithm.RS256, "r1", c -> {}));
    keySet = new JWKSet(List.of(rsa.toPublicJWK(), ec.toPublicJWK())).toJSONObject();
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.issuer("https://evil.example.org")));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.audience("someone-else")));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.audience(List.of("rp", "other"))));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.audience((String) null)));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.expirationTime(new Date(System.currentTimeMillis() - 600_000))));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.expirationTime(null)));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.issueTime(new Date(System.currentTimeMillis() + 600_000))));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.claim("nonce", "other")));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.subject(" ")));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.subject("x".repeat(256))));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.subject(null)));
    invalid(token(JWSAlgorithm.RS256, "r1", c -> c.issuer(null)));
    invalid(token(JWSAlgorithm.ES256, "r1", c -> {})); // RSA key for an ES256 token
    assertEquals("sub-1", service.validate(idp, discovery, token(JWSAlgorithm.RS256, "r1", c -> c.issueTime(null)), "n1").getSubject());
  }

  @Test
  void discoveryIsCheckedAndCached() {
    service.discovery(idp);
    service.discovery(idp);
    verify(http, times(1)).getJson(any());
    service.forget(ISSUER);
    service.discovery(idp);
    verify(http, times(2)).getJson(any());
    service.forget(ISSUER);
    discovery.put("issuer", "https://other.example.org");
    assertThrows(IllegalArgumentException.class, () -> service.discovery(idp));
    discovery.put("issuer", ISSUER);
    for (Object bad : new Object[] {"http://idp.example.org/token", 5, "https://" + "a".repeat(600), "https://idp.example.org/x#frag", "https:///nohost"}) {
      discovery.put("token_endpoint", bad);
      assertThrows(IllegalArgumentException.class, () -> service.discovery(idp), String.valueOf(bad));
    }
  }

  @Test
  void beginRefusesUnknownDisabledOrNotOfferedProviders() {
    var session = new MockHttpSession();
    assertThrows(IllegalArgumentException.class, () -> service.begin(session, null, FederationService.Mode.LOGIN, "t", "c1", null));
    assertThrows(IllegalArgumentException.class, () -> service.begin(session, "nope", FederationService.Mode.LOGIN, "t", "c1", null));
    assertThrows(IllegalArgumentException.class, () -> service.begin(session, "corp", FederationService.Mode.LOGIN, "t", "unknown-client", null));
    assertThrows(IllegalArgumentException.class, () -> service.begin(session, "corp", FederationService.Mode.LOGIN, "t", null, null));
    idp.getAppCodes().clear();
    assertThrows(IllegalArgumentException.class, () -> service.begin(session, "corp", FederationService.Mode.LOGIN, "t", "c1", null));
    assertNotNull(service.begin(session, "corp", FederationService.Mode.LINK, null, null, "u1"));
    idp.setEnabled(false);
    assertThrows(IllegalArgumentException.class, () -> service.begin(session, "corp", FederationService.Mode.LINK, null, null, "u1"));
    var appless = new Client("c2");
    when(clients.findById("c2")).thenReturn(Optional.of(appless));
    assertTrue(service.providersFor("c2").isEmpty());
    assertTrue(service.providersFor(null).isEmpty());
  }

  @Test
  void beginKeepsAtMostFivePendingCeremoniesAndAppendsToQueryEndpoints() {
    discovery.put("authorization_endpoint", ISSUER + "/authorize?tenant=1");
    var session = new MockHttpSession();
    String last = null;
    for (int i = 0; i < 7; i++)
      last = service.begin(session, "corp", FederationService.Mode.LOGIN, "t" + i, "c1", null);
    assertTrue(last.contains("?tenant=1&response_type=code"), last);
    assertTrue(last.contains("redirect_uri=https%3A%2F%2Fop.example.org%2Fauth%2Flogin%2Ffederated%2Fcallback"), last);
    @SuppressWarnings("unchecked")
    var map = (Map<String, ?>) session.getAttribute(FederationService.ATTRIBUTE);
    assertEquals(5, map.size());
  }

  /** Runs begin and returns [state, nonce]. */
  String[] begun(MockHttpSession session, FederationService.Mode mode, String userId) {
    String url = service.begin(session, "corp", mode, "tx", "c1", userId);
    var query = org.springframework.web.util.UriComponentsBuilder.fromUriString(url).build().getQueryParams().toSingleValueMap();
    return new String[] {query.get("state"), query.get("nonce")};
  }

  FederationService.Outcome finish(MockHttpSession session, String[] begun, String code, String error, String sub) throws Exception {
    doAnswer(i -> Map.<String, Object>of("id_token", token(JWSAlgorithm.RS256, "r1", c -> c.claim("nonce", begun[1]).subject(sub))))
        .when(http)
        .postForm(any(), any(), any(), any());
    return service.complete(session, begun[0], code, error);
  }

  @Test
  void completeFailsClosedOnEveryBadInput() throws Exception {
    var session = new MockHttpSession();
    assertEquals(FederationService.Kind.FAILED, service.complete(session, null, "c", null).kind());
    assertEquals(FederationService.Kind.FAILED, service.complete(session, "unknown", "c", null).kind());
    for (String[] bad : new String[][] {{"x", "denied"}, {null, null}, {" ", null}, {"x".repeat(3000), null}}) {
      var b = begun(session, FederationService.Mode.LOGIN, null);
      assertEquals(FederationService.Kind.FAILED, finish(session, b, bad[0], bad[1], "s").kind());
    }
    var b = begun(session, FederationService.Mode.LOGIN, null);
    idp.setEnabled(false);
    assertEquals(FederationService.Kind.FAILED, finish(session, b, "code", null, "s").kind());
    idp.setEnabled(true);
    b = begun(session, FederationService.Mode.LOGIN, null);
    doReturn(Map.of("access_token", "x")).when(http).postForm(any(), any(), any(), any());
    assertEquals(FederationService.Kind.FAILED, service.complete(session, b[0], "code", null).kind());
    b = begun(session, FederationService.Mode.LOGIN, null);
    doThrow(new IllegalArgumentException()).when(http).postForm(any(), any(), any(), any());
    assertEquals(FederationService.Kind.FAILED, service.complete(session, b[0], "code", null).kind());
    b = begun(session, FederationService.Mode.LOGIN, null);
    doReturn(Map.of("id_token", "not-a-jwt")).when(http).postForm(any(), any(), any(), any());
    assertEquals(FederationService.Kind.FAILED, service.complete(session, b[0], "code", null).kind());
    verify(audit, atLeast(8)).record(eq("FEDERATED_LOGIN_FAILED"), any(), any(), any(), any());
  }

  @Test
  void expiredCeremoniesAndRemovedProvidersAreRefused() throws Exception {
    var session = new MockHttpSession();
    var stale =
        new FederationService.Pending(
            "corp", FederationService.Mode.LOGIN, "tx", "c1", null, "n", "v", java.time.Instant.now().minusSeconds(5));
    session.setAttribute(FederationService.ATTRIBUTE, new LinkedHashMap<>(Map.of("old", stale)));
    assertEquals(FederationService.Kind.FAILED, service.complete(session, "old", "code", null).kind());
    var b = begun(session, FederationService.Mode.LOGIN, null);
    when(providers.findById("corp")).thenReturn(Optional.empty());
    assertEquals(FederationService.Kind.FAILED, finish(session, b, "code", null, "s").kind());
  }

  @Test
  void aLinkedAccountSignsInUnlessItIsIneligible() throws Exception {
    var link = new ExternalIdentity();
    link.setUserId("u1");
    link.setIdpSlug("corp");
    link.setSubject("sub-1");
    when(identities.findByIdpSlugAndSubject("corp", "sub-1")).thenReturn(Optional.of(link));
    var session = new MockHttpSession();
    var out = finish(session, begun(session, FederationService.Mode.LOGIN, null), "code", null, "sub-1");
    assertEquals(FederationService.Kind.LOGIN, out.kind());
    assertEquals("u1", out.userId());
    assertEquals("tx", out.transactionId());
    assertNotNull(link.getLastLoginAt());

    when(privileged.isPrivileged("u1")).thenReturn(true);
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LOGIN, null), "code", null, "sub-1").kind());
    when(privileged.isPrivileged("u1")).thenReturn(false);
    when(accounts.isMfaAllowed("u1", "c1")).thenReturn(false);
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LOGIN, null), "code", null, "sub-1").kind());
    when(accounts.isMfaAllowed("u1", "c1")).thenReturn(true);
    when(user.isEnabled()).thenReturn(false);
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LOGIN, null), "code", null, "sub-1").kind());
    when(users.findById("u1")).thenReturn(Optional.empty());
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LOGIN, null), "code", null, "sub-1").kind());
    // an unlinked subject never signs in
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LOGIN, null), "code", null, "stranger").kind());
  }

  FederationService.Outcome signIn(Consumer<JWTClaimsSet.Builder> tweak) throws Exception {
    var session = new MockHttpSession();
    var b = begun(session, FederationService.Mode.LOGIN, null);
    doAnswer(i -> Map.<String, Object>of("id_token", token(JWSAlgorithm.RS256, "r1", c -> tweak.accept(c.claim("nonce", b[1])))))
        .when(http)
        .postForm(any(), any(), any(), any());
    return service.complete(session, b[0], "code", null);
  }

  @Test
  void theProvidersSecondFactorNeverCounts() throws Exception {
    var link = new ExternalIdentity();
    link.setUserId("u1");
    link.setIdpSlug("corp");
    link.setSubject("sub-1");
    when(identities.findByIdpSlugAndSubject("corp", "sub-1")).thenReturn(Optional.of(link));
    var mfa = List.of("pwd", "mfa");
    // not trusted for MFA: even an amr with mfa is ignored
    assertFalse(signIn(c -> c.claim("amr", mfa)).providerMfa());
    // an old row that trusted the provider changes nothing (Cons, 27-11-2026)
    idp.setTrustedMfa(true);
    assertFalse(signIn(c -> c.claim("amr", mfa)).providerMfa());
    verify(audit, never()).record(eq("FEDERATED_MFA_ACCEPTED"), any(), any(), any(), any());
    // trusted, but the token does not say it: Google sends no amr at all
    assertFalse(signIn(c -> {}).providerMfa());
    assertFalse(signIn(c -> c.claim("amr", List.of("pwd"))).providerMfa());
    assertFalse(signIn(c -> c.claim("amr", "mfa")).providerMfa());
    assertFalse(signIn(c -> c.claim("amr", List.of("MFA"))).providerMfa());
  }

  @Test
  void onlyATrustedProviderAndAVerifiedAddressMatchOrCreateAnAccount() throws Exception {
    when(users.findByEmail("ana@corp.example")).thenReturn(Optional.of(user));
    // not trusted: never matched by e-mail
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "ana@corp.example").claim("email_verified", true)).kind());
    idp.setTrustedEmail(true);
    // unverified, missing or non-boolean verification: refused
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "ana@corp.example")).kind());
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "ana@corp.example").claim("email_verified", "true")).kind());
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "ana@corp.example").claim("email_verified", false)).kind());
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "not-an-address").claim("email_verified", true)).kind());
    // a look-alike address that only lowercases into the account's one (Kelvin sign U+212A)
    when(users.findByEmail("kana@corp.example")).thenReturn(Optional.of(user));
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "\u212Aana@corp.example").claim("email_verified", true)).kind());
    verify(users, never()).findByEmail("kana@corp.example");
    // a privileged account is never merged
    when(privileged.isPrivileged("u1")).thenReturn(true);
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "ana@corp.example").claim("email_verified", true)).kind());
    when(privileged.isPrivileged("u1")).thenReturn(false);
    // verified address of an existing account: merged and signed in
    var out = signIn(c -> c.claim("email", "Ana@Corp.Example").claim("email_verified", true));
    assertEquals(FederationService.Kind.LOGIN, out.kind());
    assertEquals("u1", out.userId());
    verify(identities, atLeastOnce()).save(ArgumentMatchers.<ExternalIdentity>argThat(l -> "sub-1".equals(l.getSubject()) && "u1".equals(l.getUserId())));
    verify(audit).record(eq("IDENTITY_MERGED"), any(), eq("u1"), any(), any());
  }

  @Test
  void anAllowedDomainCreatesTheAccountOnFirstSignIn() throws Exception {
    idp.setTrustedEmail(true);
    idp.setAutoDomains("corp.example,other.example");
    when(users.findByEmail(any())).thenReturn(Optional.empty());
    when(users.findByUsername("bea")).thenReturn(Optional.of(user));
    when(encoder.encode(any())).thenReturn("hash");
    when(users.save(any(User.class)))
        .thenAnswer(
            i -> {
              var saved = i.<User>getArgument(0);
              ReflectionTestUtils.setField(saved, "userId", "u1");
              return saved;
            });
    var out = signIn(c -> c.claim("email", "bea@corp.example").claim("email_verified", true));
    assertEquals(FederationService.Kind.LOGIN, out.kind());
    verify(users).save(ArgumentMatchers.<User>argThat(u -> "bea2".equals(u.getUsername()) && "bea@corp.example".equals(u.getEmail()) && u.isEnabled()));
    verify(audit).record(eq("IDENTITY_PROVISIONED"), any(), eq("u1"), any(), any());
    // other domains are not created
    assertEquals(FederationService.Kind.FAILED, signIn(c -> c.claim("email", "eve@evil.example").claim("email_verified", true)).kind());
    verify(users, times(1)).save(any(User.class));
  }

  String logoutToken(Consumer<JWTClaimsSet.Builder> tweak) throws Exception {
    return token(
        JWSAlgorithm.RS256,
        "r1",
        c -> {
          c.claim("nonce", null)
              .jwtID("j1")
              .claim("events", Map.of(FederationService.BACKCHANNEL_EVENT, Map.of()));
          tweak.accept(c);
        });
  }

  @Test
  void aValidLogoutTokenEndsTheSessionsOfAPersonWhoSignedInThroughTheProvider() throws Exception {
    var link = new ExternalIdentity();
    link.setUserId("u1");
    link.setLastLoginAt(java.time.Instant.now());
    when(identities.findByIdpSlugAndSubject("corp", "sub-1")).thenReturn(Optional.of(link));
    assertTrue(service.backchannelLogout("corp", logoutToken(c -> {})));
    verify(revocations).revokeAllSessions("u1");
    verify(audit).record(eq("FEDERATED_LOGOUT"), eq("USER"), eq("u1"), any(), any());
  }

  @Test
  void aPreviouslyProcessedLogoutIsAcknowledgedWithoutRevokingSessions() throws Exception {
    when(logoutEvents.record(any(), any(), any(), any(), any())).thenReturn(false);
    assertTrue(service.backchannelLogout("corp", logoutToken(c -> {})));
    verifyNoInteractions(revocations);
  }

  @Test
  void logoutTokensThatAreNotExactlyRightAreIgnored() throws Exception {
    var link = new ExternalIdentity();
    link.setUserId("u1");
    link.setLastLoginAt(java.time.Instant.now());
    when(identities.findByIdpSlugAndSubject("corp", "sub-1")).thenReturn(Optional.of(link));
    var old = new Date(System.currentTimeMillis() - 600_000);
    for (var bad :
        List.<Consumer<JWTClaimsSet.Builder>>of(
            c -> c.claim("nonce", "n1"), // an ID token, not a logout token
            c -> c.claim("events", Map.of("other", Map.of())),
            c -> c.jwtID(null),
            c -> c.issueTime(old),
            c -> c.issueTime(null),
            c -> c.audience("someone-else"),
            c -> c.issuer("https://evil.example"),
            c -> c.subject(null),
            c -> c.expirationTime(old), // expired beyond the 60 s allowance
            c -> c.expirationTime(null), // an expiry is required
            c -> c.claim("events", Map.of(FederationService.BACKCHANNEL_EVENT, "not-an-object")),
            c -> c.audience(List.of("rp", "other")), // several audiences need azp = this client
            c -> c.claim("azp", "other-client"))) {
      assertFalse(service.backchannelLogout("corp", logoutToken(bad)));
    }
    assertFalse(service.backchannelLogout("corp", "not-a-jwt"));
    assertFalse(service.backchannelLogout("corp", null));
    assertFalse(service.backchannelLogout("missing", logoutToken(c -> {})));
    idp.setEnabled(false);
    assertFalse(service.backchannelLogout("corp", logoutToken(c -> {})));
    idp.setEnabled(true);
    // never signed in through this provider, or not linked at all
    link.setLastLoginAt(null);
    assertTrue(service.backchannelLogout("corp", logoutToken(c -> {})));
    assertTrue(service.backchannelLogout("corp", logoutToken(c -> c.subject("stranger"))));
    verify(revocations, never()).revokeAllSessions(any());
  }

  @Test
  void linkingCreatesOnceAndNeverStealsAnIdentity() throws Exception {
    var session = new MockHttpSession();
    var created = finish(session, begun(session, FederationService.Mode.LINK, "u1"), "code", null, "new-sub");
    assertEquals(FederationService.Kind.LINKED, created.kind());
    verify(identities).save(ArgumentMatchers.<ExternalIdentity>argThat(l -> "new-sub".equals(l.getSubject()) && "u1".equals(l.getUserId())));
    verify(audit).record(eq("IDENTITY_LINKED"), any(), eq("u1"), any(), any());

    var mine = new ExternalIdentity();
    mine.setUserId("u1");
    when(identities.findByIdpSlugAndSubject("corp", "mine")).thenReturn(Optional.of(mine));
    assertEquals(FederationService.Kind.LINKED, finish(session, begun(session, FederationService.Mode.LINK, "u1"), "code", null, "mine").kind());
    verify(identities, times(1)).save(any());

    var theirs = new ExternalIdentity();
    theirs.setUserId("someone-else");
    when(identities.findByIdpSlugAndSubject("corp", "theirs")).thenReturn(Optional.of(theirs));
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LINK, "u1"), "code", null, "theirs").kind());
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LINK, null), "code", null, "x").kind());
    when(users.findById("u1")).thenReturn(Optional.empty());
    assertEquals(FederationService.Kind.FAILED, finish(session, begun(session, FederationService.Mode.LINK, "u1"), "code", null, "x").kind());
  }
}
