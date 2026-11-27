package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.DeviceGrant;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.DeviceGrantRepository;
import es.construk.authserver.service.AuditLogService;
import es.construk.authserver.service.AuthorizationService;
import es.construk.authserver.service.ClientAuthenticationService;
import es.construk.authserver.service.DeviceGrantService;
import es.construk.authserver.service.JwtService;
import es.construk.authserver.service.TokenService;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class DeviceGrantServiceTest {
  final Map<String, DeviceGrant> store = new HashMap<>();
  final DeviceGrantRepository repo = mock(DeviceGrantRepository.class);
  final AuthorizationService authorization = mock(AuthorizationService.class);
  final TokenService tokens = mock(TokenService.class);
  final ClientAuthenticationService clientAuth = mock(ClientAuthenticationService.class);
  final JwtService jwt = mock(JwtService.class);
  final AuditLogService audit = mock(AuditLogService.class);
  final Client client = new Client();
  DeviceGrantService service;

  @BeforeEach
  void setUp() {
    client.setClientId("c1");
    for (String s : new String[] {"openid", "profile"}) {
      var cs = new ClientScope();
      cs.setScope(s);
      client.getAllowedScopes().add(cs);
    }
    when(jwt.getIssuer()).thenReturn("https://auth.test/auth-server");
    when(clientAuth.authenticate(any(), any(), any(), any(), any())).thenReturn(client);
    when(repo.save(any()))
        .thenAnswer(
            i -> {
              DeviceGrant d = i.getArgument(0);
              store.put(d.getId(), d);
              return d;
            });
    when(repo.findById(anyString())).thenAnswer(i -> Optional.ofNullable(store.get(i.<String>getArgument(0))));
    when(repo.findByIdForUpdate(anyString())).thenAnswer(i -> Optional.ofNullable(store.get(i.<String>getArgument(0))));
    when(repo.findByUserCodeHash(anyString()))
        .thenAnswer(i -> store.values().stream().filter(d -> d.getUserCodeHash().equals(i.getArgument(0))).findFirst());
    when(repo.findByDeviceCodeHashForUpdate(anyString()))
        .thenAnswer(i -> store.values().stream().filter(d -> d.getDeviceCodeHash().equals(i.getArgument(0))).findFirst());
    service = new DeviceGrantService(repo, authorization, tokens, clientAuth, jwt, audit);
  }

  Map<String, Object> start() {
    return service.start(client, "openid profile", "203.0.113.9");
  }

  String poll(String deviceCode) {
    try {
      service.poll(null, deviceCode, "c1", null, null, null);
      return "tokens";
    } catch (OAuthJsonException ex) {
      return ex.getCode();
    }
  }

  DeviceGrant only() {
    return store.values().iterator().next();
  }

  @Test
  void startRejectsBadScopes() {
    for (String scope : new String[] {null, " ", "profile", "openid email"}) {
      var ex = assertThrows(OAuthJsonException.class, () -> service.start(client, scope, "1.1.1.1"));
      assertEquals("invalid_scope", ex.getCode());
    }
    doThrow(new OAuthJsonException("unauthorized_client")).when(authorization).validateGrant(client, DeviceGrantService.GRANT);
    assertThrows(OAuthJsonException.class, () -> service.start(client, "openid", "1.1.1.1"));
    assertTrue(store.isEmpty());
  }

  @Test
  void startReturnsCodesAndStoresOnlyDigests() {
    var body = start();
    String deviceCode = (String) body.get("device_code");
    String userCode = (String) body.get("user_code");
    assertTrue(userCode.matches("[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}"));
    assertEquals(600L, body.get("expires_in"));
    assertEquals(5, body.get("interval"));
    assertTrue(((String) body.get("verification_uri_complete")).contains("user_code=" + userCode));
    var row = only();
    assertNotEquals(deviceCode, row.getDeviceCodeHash());
    assertFalse(row.getUserCodeHash().contains(userCode.replace("-", "")));
    // Case, dashes and spaces do not matter when typing the code.
    assertTrue(service.pending(userCode.toLowerCase().replace("-", " ")).isPresent());
    assertTrue(service.pending(null).isEmpty());
    assertTrue(service.pending("BBBB-BBBB").isEmpty());
  }

  @Test
  void pendingIgnoresExpiredAndAnsweredRequests() {
    var userCode = (String) start().get("user_code");
    var row = only();
    assertTrue(service.pendingById(row.getId()).isPresent());
    assertTrue(service.pendingById(null).isEmpty());
    row.setStatus(DeviceGrant.DENIED);
    assertTrue(service.pending(userCode).isEmpty());
    row.setStatus(DeviceGrant.PENDING);
    row.setExpiresAt(Instant.now().minusSeconds(1));
    assertTrue(service.pending(userCode).isEmpty());
    assertTrue(service.pendingById(row.getId()).isEmpty());
  }

  @Test
  void pollWalksThroughPendingSlowDownApprovalAndSingleRedemption() {
    String deviceCode = (String) start().get("device_code");
    var row = only();
    assertEquals("authorization_pending", poll(deviceCode));
    assertEquals("slow_down", poll(deviceCode));
    assertEquals(10, row.getPollInterval());
    row.setLastPollAt(Instant.now().minusSeconds(60));

    String url = service.authorizeUrl(row.getId(), "st4te");
    assertTrue(url.startsWith("https://auth.test/auth-server/authorize?"));
    assertTrue(url.contains("code_challenge_method=S256") && url.contains("state=st4te"));
    assertTrue(url.contains("redirect_uri=https://auth.test/auth-server/device/callback"));
    assertNotNull(row.getCodeVerifier());

    assertFalse(service.approved("missing", "x".repeat(43)));
    assertFalse(service.approved(row.getId(), "not a credential"));
    String code = "c".repeat(64);
    assertTrue(service.approved(row.getId(), code));
    assertFalse(service.approved(row.getId(), code), "an answered request cannot be approved again");

    String callback = service.callbackUri();
    String verifier = row.getCodeVerifier();
    when(tokens.exchangeCodeForTokens(any(), eq(code), eq(callback), any(), any(), any(), any(), eq(verifier), any(), any()))
        .thenReturn(Map.of("access_token", "t"));
    row.setLastPollAt(Instant.now().minusSeconds(60));
    assertEquals("tokens", poll(deviceCode));
    assertNull(row.getAuthCode());
    assertNull(row.getCodeVerifier());
    assertEquals("invalid_grant", poll(deviceCode));
    verify(audit).record("DEVICE_REDEEMED", "CLIENT", "c1", null, null);
  }

  @Test
  void anApprovedCodeThatLapsedTurnsIntoExpiredToken() {
    String deviceCode = (String) start().get("device_code");
    var row = only();
    service.authorizeUrl(row.getId(), "s");
    service.approved(row.getId(), "c".repeat(64));
    when(tokens.exchangeCodeForTokens(any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
        .thenThrow(new OAuthJsonException("invalid_grant"));
    assertEquals("expired_token", poll(deviceCode));
    assertEquals(DeviceGrant.CONSUMED, row.getStatus());
  }

  @Test
  void aClientThatRequiresDpopKeepsItsAuthorizationUntilItSendsAProof() {
    client.setDpopBoundAccessTokens(true);
    String deviceCode = (String) start().get("device_code");
    var row = only();
    service.authorizeUrl(row.getId(), "s");
    service.approved(row.getId(), "c".repeat(64));
    assertEquals("invalid_dpop_proof", poll(deviceCode));
    assertEquals(DeviceGrant.APPROVED, row.getStatus(), "not consumed without a proof");
    var proofs = new es.construk.authserver.service.DpopProofService.Proofs(java.util.List.of("p"));
    when(tokens.exchangeCodeForTokens(any(), any(), any(), any(), any(), any(), any(), any(), any(), eq(proofs)))
        .thenThrow(new OAuthJsonException("invalid_dpop_proof"));
    row.setLastPollAt(Instant.now().minusSeconds(60));
    var ex = assertThrows(OAuthJsonException.class,
        () -> service.poll(null, deviceCode, "c1", null, null, null, proofs));
    assertEquals("invalid_dpop_proof", ex.getCode(), "a bad proof is not reported as expired_token");
  }

  @Test
  void denialExpiryAndWrongClientAreReported() {
    String deviceCode = (String) start().get("device_code");
    var row = only();
    service.deny("missing");
    service.deny(row.getId());
    assertEquals(DeviceGrant.DENIED, row.getStatus());
    service.deny(row.getId());
    verify(audit, times(1)).record("DEVICE_DENIED", "CLIENT", "c1", null, null);
    assertEquals("access_denied", poll(deviceCode));
    assertEquals("invalid_grant", poll(deviceCode));

    String second = (String) start().get("device_code");
    var row2 = store.values().stream().filter(d -> !d.getId().equals(row.getId())).findFirst().orElseThrow();
    row2.setExpiresAt(Instant.now().minusSeconds(1));
    assertEquals("expired_token", poll(second));

    String third = (String) start().get("device_code");
    client.setClientId("other");
    assertEquals("invalid_grant", poll(third));
    client.setClientId("c1");
    assertEquals("invalid_grant", poll("short"));
    assertEquals("invalid_grant", poll("z".repeat(43)));
  }

  @Test
  void authorizeUrlRefusesAnsweredOrExpiredRequests() {
    start();
    var row = only();
    assertThrows(OAuthJsonException.class, () -> service.authorizeUrl("missing", "s"));
    row.setExpiresAt(Instant.now().minusSeconds(1));
    assertEquals("expired_token", assertThrows(OAuthJsonException.class, () -> service.authorizeUrl(row.getId(), "s")).getCode());
    row.setExpiresAt(Instant.now().plusSeconds(60));
    row.setStatus(DeviceGrant.APPROVED);
    assertThrows(OAuthJsonException.class, () -> service.authorizeUrl(row.getId(), "s"));
    row.setStatus(DeviceGrant.PENDING);
    row.setExpiresAt(Instant.now().minusSeconds(1));
    assertFalse(service.approved(row.getId(), "c".repeat(64)));
  }

  @Test
  void userCodeHashIgnoresCaseDashesAndNull() {
    assertEquals(DeviceGrantService.userCodeHash("abcd-efgh"), DeviceGrantService.userCodeHash("ABCDEFGH"));
    assertNotEquals(DeviceGrantService.userCodeHash(null), DeviceGrantService.userCodeHash("ABCDEFGH"));
  }
}
