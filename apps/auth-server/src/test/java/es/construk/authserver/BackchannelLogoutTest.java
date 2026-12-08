package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.data.internal.SubjectType;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import es.construk.authserver.service.*;
import java.io.IOException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.*;

@ContextConfiguration(initializers = BackchannelLogoutTest.BackchannelDestinationInitializer.class)
class BackchannelLogoutTest extends BrowserSessionTestSupport {
  static class BackchannelDestinationInitializer
      implements ApplicationContextInitializer<ConfigurableApplicationContext> {
    @Override
    public void initialize(ConfigurableApplicationContext context) {
      context
          .getEnvironment()
          .getPropertySources()
          .addFirst(
              new MapPropertySource(
                  "backchannel-test-destinations",
                  Map.of("oidc.backchannel.destinations[https://rp.test][0]", "192.0.2.1")));
    }
  }

  @Autowired OutboxEventRepository events;
  @Autowired OutboxStore store;
  @Autowired OutboxDispatcher dispatcher;
  @Autowired BackchannelLogoutService backchannel;
  @Autowired es.construk.authserver.config.OutboxProperties outboxProperties;
  @Autowired AuthorizationRevocationService revocations;
  @Autowired PlatformTransactionManager transactions;
  @Autowired JwtService jwt;
  @MockitoBean BackchannelHttpClient http;
  @MockitoBean es.construk.authserver.service.PrivilegedStepUp stepUp;
  @MockitoBean PairwiseSubjectService pairwiseSubjects;

  @BeforeEach
  void isolateOutbox() throws Exception {
    events.deleteAll();
    doAnswer(invocation -> ((java.util.function.Supplier<?>) invocation.getArgument(1)).get())
        .when(stepUp)
        .execute(anyString(), any());
    reset(http);
    outboxProperties.setMaxAttempts(5);
    outboxProperties.setRetrySeconds(30);
    when(http.post(anyString(), anyString()))
        .thenAnswer(
            i -> {
              assertFalse(TransactionSynchronizationManager.isActualTransactionActive());
              return 200;
            });
    when(pairwiseSubjects.subjectForIssuance(any(), anyString()))
        .thenAnswer(i -> i.getArgument(1));
    when(pairwiseSubjects.subjectForExisting(any(), anyString()))
        .thenAnswer(i -> i.getArgument(1));
  }

  Fixture registered() throws Exception {
    var f = fixture(false);
    f.client().setBackchannelLogoutUri("https://rp.test/logout?tenant=example");
    f.client().setBackchannelLogoutSessionRequired(true);
    clients.save(f.client());
    return f;
  }

  @ParameterizedTest
  @NullSource
  @ValueSource(strings = {"bad", "OIDC_BACKCHANNEL_LOGOUT:not-a-uuid"})
  void malformedEventKeyIsDeadLetteredWithoutPosting(String eventKey) {
    var result =
        backchannel.deliver(
            new OutboxStore.Delivery(
                "event", BackchannelLogoutService.TYPE, "{}", "lease", 1, eventKey));

    assertFalse(result.success());
    assertEquals("INVALID_EVENT_KEY", result.code());
    verifyNoInteractions(http);
  }

  @ParameterizedTest
  @EnumSource(
      value = AccessTokenFormat.class,
      names = {"OPAQUE", "JWT"})
  void signedNotificationUsesClientBindingAndLogoutPreservesOfflineGrant(AccessTokenFormat format)
      throws Exception {
    var f = registered();
    f.client().setAccessTokenFormat(format);
    clients.save(f.client());
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    var initial = SignedJWT.parse((String) first.get("id_token")).getJWTClaimsSet();
    assertEquals(bindingFor(family(first)), initial.getStringClaim("sid"));
    assertNotEquals(opFor(family(first)), initial.getStringClaim("sid"));
    // AR-8: the sign-in is recorded with the same sid the application receives.
    assertEquals(
        initial.getStringClaim("sid"),
        jdbc.queryForObject(
            "select sid from oidc_auth_success_login where client_id = ? order by id desc limit 1",
            String.class,
            f.client().getClientId()));
    var renewed = refresh(f, first);
    assertEquals(
        initial.getStringClaim("sid"),
        SignedJWT.parse((String) renewed.get("id_token")).getJWTClaimsSet().getStringClaim("sid"));
    revocations.logout(browser);
    revocations.logout(browser);
    assertEquals(1, events.count());
    assertNotNull(opRecords.findById(opFor(family(first))).orElseThrow().getRevokedAt());
    assertNotNull(refresh(f, renewed).get("refresh_token"));
    dispatcher.dispatch();
    var raw = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(http).post(eq(f.client().getBackchannelLogoutUri()), raw.capture());
    var signed = SignedJWT.parse(raw.getValue());
    assertEquals("logout+jwt", signed.getHeader().getType().toString());
    var key =
        JWKSet.parse(jwt.publicJwks()).getKeyByKeyId(signed.getHeader().getKeyID()).toRSAKey();
    assertTrue(signed.verify(new RSASSAVerifier(key.toRSAPublicKey())));
    var claims = signed.getJWTClaimsSet();
    assertEquals(jwt.getIssuer(), claims.getIssuer());
    assertEquals(List.of(f.client().getClientId()), claims.getAudience());
    assertEquals(f.user().getUserId(), claims.getSubject());
    assertEquals(initial.getStringClaim("sid"), claims.getStringClaim("sid"));
    assertEquals(
        Map.of(BackchannelLogoutService.EVENT, Map.of()), claims.getJSONObjectClaim("events"));
    assertEquals(
        120,
        claims.getExpirationTime().toInstant().getEpochSecond()
            - claims.getIssueTime().toInstant().getEpochSecond());
    assertTrue(claims.getExpirationTime().toInstant().isAfter(Instant.now()));
    assertFalse(claims.getClaims().containsKey("nonce"));
    var event = events.findAll().getFirst();
    assertNotNull(UUID.fromString(claims.getJWTID()));
    assertEquals("DELIVERED", event.getStatus());
    assertFalse(event.getPayload().contains(raw.getValue()));
    assertThrows(
        es.construk.authserver.exception.OAuthJsonException.class,
        () -> jwt.validateLogoutHint(raw.getValue(), f.user().getUserId()));
    mvc.perform(get("/.well-known/openid-configuration"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.backchannel_logout_supported").value(true))
        .andExpect(jsonPath("$.backchannel_logout_session_supported").value(true));
  }

  @Test
  void sameBrowserHasDifferentSidAndOneNotificationForEachClient() throws Exception {
    var f = registered();
    var other = registered();
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    var second = redeem(f, webCode(f, browser, false));
    var sameUser = new Fixture(other.client(), f.user(), other.code(), other.verifier());
    var third = redeem(sameUser, webCode(sameUser, browser, false));
    assertEquals(bindingFor(family(first)), bindingFor(family(second)));
    assertNotEquals(bindingFor(family(first)), bindingFor(family(third)));
    revocations.logout(browser);
    assertEquals(2, events.count());
    dispatcher.dispatch();
    verify(http, times(2)).post(anyString(), anyString());
  }

  @Test
  void pairwiseLogoutSubjectMatchesTheIdTokenAndKeepsTheSameSessionId() throws Exception {
    var f = registered();
    f.client().setSubjectType(SubjectType.PAIRWISE);
    clients.save(f.client());
    when(pairwiseSubjects.subjectForIssuance(any(), eq(f.user().getUserId())))
        .thenReturn("pairwise-user-subject");
    when(pairwiseSubjects.subjectForExisting(any(), eq(f.user().getUserId())))
        .thenReturn("pairwise-user-subject");
    var browser = new MockHttpSession();

    var tokenResponse = redeem(f, webCode(f, browser, false));
    var idClaims = SignedJWT.parse((String) tokenResponse.get("id_token")).getJWTClaimsSet();
    revocations.logout(browser);
    dispatcher.dispatch();
    var raw = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(http).post(eq(f.client().getBackchannelLogoutUri()), raw.capture());
    var logoutClaims = SignedJWT.parse(raw.getValue()).getJWTClaimsSet();

    assertEquals("pairwise-user-subject", idClaims.getSubject());
    assertEquals(idClaims.getSubject(), logoutClaims.getSubject());
    assertEquals(idClaims.getStringClaim("sid"), logoutClaims.getStringClaim("sid"));
  }

  @Test
  void administrativeRegistrationValidatesOperatorPolicyAndSupportsRemoval() throws Exception {
    var f = fixture(false);
    var auth =
        opaqueToken()
            .authorities(
                new org.springframework.security.core.authority.SimpleGrantedAuthority(
                    "ROLE_GLOBAL_superadmin"));
    String path = "/admin/clients/" + f.client().getClientId();
    mvc.perform(
            put(path)
                .with(auth)
                .contentType("application/json")
                .content(
                    "{\"backchannelLogoutUri\":\"https://rp.test/logout\",\"backchannelLogoutSessionRequired\":true}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.backchannelLogoutSessionRequired").value(true))
        .andExpect(jsonPath("$.backchannelLogoutUri").value("https://rp.test/logout"));
    mvc.perform(
            put(path)
                .with(auth)
                .contentType("application/json")
                .content("{\"backchannelLogoutUri\":\"https://metadata.test/latest\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(
            put(path)
                .with(auth)
                .contentType("application/json")
                .content("{\"backchannelLogoutUri\":\"\"}"))
        .andExpect(status().isBadRequest());
    mvc.perform(
            put(path)
                .with(auth)
                .contentType("application/json")
                .content(
                    "{\"backchannelLogoutUri\":\"\",\"backchannelLogoutSessionRequired\":false}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.backchannelLogoutSessionRequired").value(false));
    assertNull(clients.findById(f.client().getClientId()).orElseThrow().getBackchannelLogoutUri());
  }

  @Test
  void revocationAndEnqueueRollBackTogetherAndCannotDispatchInTransaction() throws Exception {
    var f = registered();
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    var tx = new TransactionTemplate(transactions);
    tx.executeWithoutResult(
        status -> {
          revocations.logout(browser);
          assertEquals(1, events.count());
          status.setRollbackOnly();
        });
    assertEquals(0, events.count());
    assertNull(opRecords.findById(opFor(family(first))).orElseThrow().getRevokedAt());
    assertThrows(
        org.springframework.transaction.IllegalTransactionStateException.class,
        () -> tx.executeWithoutResult(status -> dispatcher.dispatch()));
    revocations.logout(browser);
    assertEquals(1, events.count());
  }

  @Test
  void standardMetadataAliasesAreAcceptedAtCreationAndClientDeletionCancelsDelivery()
      throws Exception {
    var f = fixture(false);
    var auth =
        opaqueToken()
            .authorities(
                new org.springframework.security.core.authority.SimpleGrantedAuthority(
                    "ROLE_GLOBAL_superadmin"));
    String id = "registered-" + UUID.randomUUID();
    mvc.perform(
            post("/admin/apps/" + f.client().getApp().getCode() + "/clients")
                .with(auth)
                .contentType("application/json")
                .content(
                    "{\"clientId\":\""
                        + id
                        + "\",\"confidential\":false,\"requirePkce\":true,\"requireMfa\":false,"
                        + "\"backchannel_logout_uri\":\"https://rp.test/logout\",\"backchannel_logout_session_required\":true}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.backchannelLogoutUri").value("https://rp.test/logout"));
    assertTrue(clients.findById(id).orElseThrow().isBackchannelLogoutSessionRequired());
    var registered = enqueueLogout();
    mvc.perform(delete("/admin/superadmin/clients/" + registered.client().getClientId()).with(auth))
        .andExpect(status().isOk());
    dispatcher.dispatch();
    assertEquals("REGISTRATION_CHANGED", events.findAll().getFirst().getLastError());
    verifyNoInteractions(http);
  }

  @Test
  void outboxKeysAreImmutableAndEnqueueRequiresTheOriginatingTransaction() {
    var tx = new TransactionTemplate(transactions);
    tx.executeWithoutResult(status -> store.enqueue("aggregate-event", "future", "first"));
    tx.executeWithoutResult(
        status -> store.enqueue("aggregate-event", "other-type", "replacement"));
    assertEquals(1, events.count());
    assertEquals("first", events.findByEventKey("aggregate-event").orElseThrow().getPayload());
    assertThrows(
        org.springframework.transaction.IllegalTransactionStateException.class,
        () -> store.enqueue("without-tx", "future", "{}"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"OP_SESSION", "ALL_SESSIONS", "CREDENTIAL"})
  void explicitRevocationNotifiesAndRevokesBoundGrants(String scope) throws Exception {
    var f = registered();
    var browser = new MockHttpSession();
    var first = redeem(f, webCode(f, browser, false));
    switch (scope) {
      case "OP_SESSION" -> revocations.revokeOpSession(f.user().getUserId(), opFor(family(first)));
      case "ALL_SESSIONS" -> revocations.revokeAllSessions(f.user().getUserId());
      default -> revocations.revokeForUser(f.user().getUserId());
    }
    assertEquals(1, events.count());
    assertFalse(tokenIntrospection.introspect((String) first.get("access_token"), null).active());
    dispatcher.dispatch();
    assertEquals("DELIVERED", events.findAll().getFirst().getStatus());
  }

  @Test
  void unavailableRpDoesNotHoldUserLocksOrUndoLocalRevocation() throws Exception {
    var f = registered();
    var browser = new MockHttpSession();
    var issued = redeem(f, webCode(f, browser, false));
    revocations.logout(browser);
    CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
    when(http.post(anyString(), anyString()))
        .thenAnswer(
            i -> {
              assertFalse(TransactionSynchronizationManager.isActualTransactionActive());
              entered.countDown();
              assertTrue(release.await(10, TimeUnit.SECONDS));
              throw new IOException();
            });
    var executor = Executors.newSingleThreadExecutor();
    try {
      var sending = executor.submit(dispatcher::dispatch);
      assertTrue(entered.await(5, TimeUnit.SECONDS));
      assertTimeoutPreemptively(
          java.time.Duration.ofSeconds(3),
          () -> revocations.revokeAllSessions(f.user().getUserId()));
      assertNotNull(opRecords.findById(opFor(family(issued))).orElseThrow().getRevokedAt());
      release.countDown();
      sending.get(120, TimeUnit.SECONDS);
      assertEquals("PENDING", events.findAll().getFirst().getStatus());
    } finally {
      release.countDown();
      executor.shutdownNow();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {408, 429, 500, 503})
  void recoverableResponsesBackOffAndReuseTheEventIdForTheSameLogout(int code)
      throws Exception {
    enqueueLogout();
    when(http.post(anyString(), anyString())).thenReturn(code, 204);
    dispatcher.dispatch();
    var event = events.findAll().getFirst();
    assertEquals("PENDING", event.getStatus());
    assertEquals(1, event.getAttempts());
    assertTrue(event.getAvailableAt().isAfter(Instant.now().plusSeconds(20)));
    dispatcher.dispatch();
    verify(http, times(1)).post(anyString(), anyString());
    makeDue(event.getId());
    dispatcher.dispatch();
    assertEquals("DELIVERED", events.findById(event.getId()).orElseThrow().getStatus());
    var raw = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(http, times(2)).post(anyString(), raw.capture());
    var firstClaims = SignedJWT.parse(raw.getAllValues().getFirst()).getJWTClaimsSet();
    var retryClaims = SignedJWT.parse(raw.getAllValues().getLast()).getJWTClaimsSet();
    assertEquals(firstClaims.getJWTID(), retryClaims.getJWTID());
    assertEquals(firstClaims.getStringClaim("sid"), retryClaims.getStringClaim("sid"));
    assertEquals(firstClaims.getSubject(), retryClaims.getSubject());
    assertEquals(firstClaims.getAudience(), retryClaims.getAudience());
  }

  @ParameterizedTest
  @ValueSource(ints = {201, 302, 400, 401, 404})
  void terminalResponsesAreNeverRetried(int code) throws Exception {
    enqueueLogout();
    when(http.post(anyString(), anyString())).thenReturn(code);
    dispatcher.dispatch();
    dispatcher.dispatch();
    assertEquals("DEAD", events.findAll().getFirst().getStatus());
    verify(http, times(1)).post(anyString(), anyString());
    assertEquals(
        1,
        jdbc.queryForObject(
            "select count(*) from audit_log where action='OUTBOX_DEAD' and target_id=?",
            Integer.class,
            events.findAll().getFirst().getId()));
  }

  @Test
  void retriesAreBoundedAndDeadLetterHasNoCredentials() throws Exception {
    enqueueLogout();
    outboxProperties.setMaxAttempts(2);
    when(http.post(anyString(), anyString())).thenThrow(new IOException("must not be logged"));
    dispatcher.dispatch();
    var id = events.findAll().getFirst().getId();
    makeDue(id);
    dispatcher.dispatch();
    var event = events.findById(id).orElseThrow();
    assertEquals("DEAD", event.getStatus());
    assertEquals(2, event.getAttempts());
    assertEquals("NETWORK_FAILURE", event.getLastError());
    dispatcher.dispatch();
    verify(http, times(2)).post(anyString(), anyString());
  }

  @Test
  void registrationChangeAndBlockedDestinationArePermanent() throws Exception {
    var f = enqueueLogout();
    f.client().setBackchannelLogoutUri("https://another.test/logout");
    clients.save(f.client());
    dispatcher.dispatch();
    assertEquals("REGISTRATION_CHANGED", events.findAll().getFirst().getLastError());
    verifyNoInteractions(http);
    events.deleteAll();
    enqueueLogout();
    when(http.post(anyString(), anyString())).thenThrow(new IllegalArgumentException());
    dispatcher.dispatch();
    assertEquals("DESTINATION_BLOCKED", events.findAll().getFirst().getLastError());
  }

  @Test
  void concurrentClaimsAndExpiredLeasesFenceStaleCompletions() throws Exception {
    enqueueLogout();
    String id = events.findAll().getFirst().getId();
    var executor = Executors.newFixedThreadPool(2);
    var start = new CountDownLatch(1);
    try {
      Callable<OutboxStore.Delivery> claim =
          () -> {
            start.await();
            return store.claim(id);
          };
      var one = executor.submit(claim);
      var two = executor.submit(claim);
      start.countDown();
      var a = one.get(120, TimeUnit.SECONDS);
      var b = two.get(120, TimeUnit.SECONDS);
      assertTrue(a == null ^ b == null);
      var original = a != null ? a : b;
      jdbc.update("update identity_outbox set lease_until='2000-01-01 00:00:00' where id=?", id);
      var replacement = store.claim(id);
      assertNotNull(replacement);
      assertNotEquals(original.lease(), replacement.lease());
      store.complete(original, OutboxStore.Result.delivered());
      assertEquals("PENDING", events.findById(id).orElseThrow().getStatus());
      store.complete(replacement, OutboxStore.Result.delivered());
      assertEquals("DELIVERED", events.findById(id).orElseThrow().getStatus());
      assertNull(store.claim(id));
    } finally {
      executor.shutdownNow();
    }
  }

  @Test
  void leasesAndRetryDeadlinesUseTheSharedDatabaseClock() throws Exception {
    enqueueLogout();
    String id = events.findAll().getFirst().getId();
    Instant beforeClaim = databaseNow();
    assertTrue(store.due().contains(id));

    var delivery = store.claim(id);
    assertNotNull(delivery);
    Instant leaseUntil = events.findById(id).orElseThrow().getLeaseUntil();
    Instant afterClaim = databaseNow();
    assertTrue(leaseUntil.isAfter(beforeClaim.plusSeconds(59)));
    assertTrue(leaseUntil.isBefore(afterClaim.plusSeconds(61)));
    assertFalse(store.due().contains(id), "a live lease must hide the event from every worker");

    store.complete(delivery, OutboxStore.Result.retry("NETWORK_FAILURE"));
    Instant availableAt = events.findById(id).orElseThrow().getAvailableAt();
    Instant afterRetry = databaseNow();
    assertTrue(availableAt.isAfter(afterRetry.plusSeconds(28)));
    assertTrue(availableAt.isBefore(afterRetry.plusSeconds(32)));
    assertFalse(store.due().contains(id));
  }

  private Instant databaseNow() {
    return jdbc.queryForObject("select current_timestamp", java.sql.Timestamp.class).toInstant();
  }

  @Test
  void aCrashedLastAttemptIsADeadLetterAndAnUnknownEventWaitsForItsVersion() throws Exception {
    enqueueLogout();
    outboxProperties.setMaxAttempts(1);
    String id = events.findAll().getFirst().getId();
    assertNotNull(store.claim(id));
    jdbc.update("update identity_outbox set lease_until='2000-01-01 00:00:00' where id=?", id);
    assertNull(store.claim(id));
    assertEquals("LEASE_EXHAUSTED", events.findById(id).orElseThrow().getLastError());
    new TransactionTemplate(transactions)
        .executeWithoutResult(s -> store.enqueue("future-event", "UNSUPPORTED", "{}"));
    // Test handler selection with an explicitly due event, independently of DB timestamp rounding.
    makeDue(events.findByEventKey("future-event").orElseThrow().getId());
    dispatcher.dispatch();
    // Another version may know the type (rolling deploy, rollback): it waits instead of dying.
    var unknown = events.findByEventKey("future-event").orElseThrow();
    assertEquals("PENDING", unknown.getStatus());
    assertEquals("UNKNOWN_EVENT", unknown.getLastError());
    verifyNoInteractions(http);
  }

  Fixture enqueueLogout() throws Exception {
    var f = registered();
    var browser = new MockHttpSession();
    redeem(f, webCode(f, browser, false));
    revocations.logout(browser);
    return f;
  }

  void makeDue(String id) {
    jdbc.update(
        // A past wall-time literal avoids mixing JDBC's local timezone with Hibernate's UTC.
        "update identity_outbox set available_at='2000-01-01 00:00:00' where id=?", id);
  }
}
