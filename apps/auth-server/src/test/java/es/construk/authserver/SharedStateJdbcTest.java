package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.bff.BffLoginTransactions;
import es.construk.authserver.bff.BffSession;
import es.construk.authserver.bff.BffSessionStore;
import es.construk.authserver.bff.JdbcBffLoginTransactions;
import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.jpa.entity.FactorProof;
import es.construk.authserver.security.EncryptedJsonCodec;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.PreAuthContext;
import es.construk.authserver.web.JdbcRateLimitStore;
import es.construk.authserver.web.RateLimitStore;
import es.construk.authserver.web.SharedStateKeyHasher;
import es.construk.authserver.util.TokenDigests;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.io.ByteArrayOutputStream;
import java.io.ObjectOutputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.concurrent.*;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.convert.ConversionService;
import org.springframework.core.convert.ConversionFailedException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.session.Session;
import org.springframework.session.config.SessionRepositoryCustomizer;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.session.SessionRepository;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.jdbc.Sql;
import org.springframework.transaction.support.TransactionOperations;

/** Exercises the JDBC shared-state profile; PostgreSQL-only atomic upsert assertions run in CI. */
@TestPropertySource(
    properties = {
      "app.shared-state.mode=jdbc",
      "app.shared-state.rate-limit.max-keys=2",
    })
@Sql(
    scripts = "classpath:shared-state-test-schema.sql",
    executionPhase = Sql.ExecutionPhase.BEFORE_TEST_METHOD)
class SharedStateJdbcTest extends SecurityFlowTestSupport {
  @DynamicPropertySource
  static void jdbcSharedState(DynamicPropertyRegistry properties) {
    properties.add("app.shared-state.mode", () -> "jdbc");
  }

  @Autowired JdbcTemplate jdbc;
  @Autowired DataSource dataSource;
  @Autowired TransactionOperations transactions;
  @Autowired ConversionService springSessionConversionService;
  @Autowired SessionRepositoryCustomizer<JdbcIndexedSessionRepository> sessionCustomizer;
  @Autowired BffSessionStore bffSessions;
  @Autowired BffLoginTransactions loginTransactions;
  @Autowired RateLimitStore rateLimits;
  @Autowired SharedStateKeyHasher keyHasher;
  @Autowired EncryptedJsonCodec codec;
  @Autowired SecretEnvelope envelope;

  @Test
  @org.junit.jupiter.api.condition.EnabledIfSystemProperty(
      named = "audit.jdbc.url", matches = "jdbc:postgresql:.*")
  void twoBffControllersShareOneRefreshAcrossJdbcLocks() throws Exception {
    var props = new es.construk.authserver.bff.BffPortalAdminProperties();
    props.setIssuer("https://auth.test/auth-server");
    props.setClientSecret("local-test-client-secret");
    var http = org.mockito.Mockito.mock(es.construk.authserver.bff.BffHttp.class);
    var upstream = org.mockito.Mockito.spy(new es.construk.authserver.bff.BffOidcClient(props, http));
    org.mockito.Mockito.when(http.send(org.mockito.ArgumentMatchers.any()))
        .thenReturn(new es.construk.authserver.bff.BffHttp.Response(200, "{}", java.util.Map.of()));
    var refreshing = new CountDownLatch(1);
    var release = new CountDownLatch(1);
    org.mockito.Mockito.doAnswer(invocation -> {
      refreshing.countDown();
      assertTrue(release.await(5, TimeUnit.SECONDS));
      return new es.construk.authserver.bff.BffOidcClient.TokenSet("at-new", 300, "rt-new", null);
    }).when(upstream).refresh("rt-old");
    var now = Instant.now();
    String id = bffSessions.create(new BffSession(
        "account", "sid-refresh", "user", "User", List.of("pwd"), now,
        new BffSession.Tokens("at-old", now.plusSeconds(1), "rt-old", null),
        "csrf", now, now, now.plusSeconds(300)));
    java.util.function.Supplier<es.construk.authserver.bff.BffApiProxyController> node = () -> {
      var beans = new org.springframework.beans.factory.support.StaticListableBeanFactory();
      beans.addBean("lock", new es.construk.authserver.web.JdbcAuthorizationSessionLockManager(
          dataSource, keyHasher, Duration.ofSeconds(5)));
      var store = new es.construk.authserver.bff.JdbcBffSessionStore(
          new JdbcTemplate(dataSource), codec, keyHasher, props);
      return new es.construk.authserver.bff.BffApiProxyController(props, store, upstream, http,
          beans.getBeanProvider(es.construk.authserver.web.AuthorizationSessionLock.class));
    };
    var first = node.get();
    var second = node.get();
    try (var pool = Executors.newFixedThreadPool(2)) {
      try {
        var aResponse = pool.submit(() -> bffRead(first, id));
        assertTrue(refreshing.await(5, TimeUnit.SECONDS));
        var bResponse = pool.submit(() -> bffRead(second, id));
        assertThrows(TimeoutException.class, () -> bResponse.get(200, TimeUnit.MILLISECONDS));
        release.countDown();
        assertEquals(200, aResponse.get(120, TimeUnit.SECONDS));
        assertEquals(200, bResponse.get(120, TimeUnit.SECONDS));
      } finally {
        release.countDown();
      }
      org.mockito.Mockito.verify(upstream, org.mockito.Mockito.times(1)).refresh("rt-old");
      assertEquals("rt-new", bffSessions.find(id).orElseThrow().tokens().refreshToken());
    } finally {
      bffSessions.delete(id);
    }
  }

  private static int bffRead(es.construk.authserver.bff.BffApiProxyController node, String id)
      throws java.io.IOException {
    var request = new MockHttpServletRequest("GET", "/bff/portal-admin/api/apps");
    request.setCookies(new jakarta.servlet.http.Cookie(
        es.construk.authserver.bff.BffCookies.SESSION, id));
    var response = new org.springframework.mock.web.MockHttpServletResponse();
    node.read(request, response);
    return response.getStatus();
  }

  @Test
  void explicitlySelectsTheJdbcSharedStateStores() {
    assertInstanceOf(JdbcRateLimitStore.class, rateLimits);
    assertInstanceOf(JdbcBffLoginTransactions.class, loginTransactions);
    assertInstanceOf(es.construk.authserver.bff.JdbcBffSessionStore.class, bffSessions);
  }

  @Test
  void sessionAttributeSerializerEnforcesSerializationAndSizeLimits() {
    assertConversionFailure(
        IllegalArgumentException.class,
        () -> springSessionConversionService.convert(new Object(), byte[].class));
    assertConversionFailure(
        IllegalArgumentException.class,
        () -> springSessionConversionService.convert("x".repeat(1_100_000), byte[].class));
  }

  @Test
  void sessionAttributeSerializerRejectsMalformedVersionsAndPayloads() throws Exception {
    assertConversionFailure(IllegalStateException.class, () -> readSessionAttribute(new byte[2_097_153]));
    assertConversionFailure(
        IllegalStateException.class,
        () -> readSessionAttribute(sealSessionAttribute("unsupported:v1\nAA==")));
    assertConversionFailure(
        IllegalStateException.class,
        () -> readSessionAttribute(sealSessionAttribute("auth-session-attribute:v1\n%%%")));

    byte[] oversizedPlaintext = new byte[1_048_577];
    String oversizedBase64 = Base64.getEncoder().encodeToString(oversizedPlaintext);
    assertConversionFailure(
        IllegalStateException.class,
        () ->
            readSessionAttribute(
                sealSessionAttribute("auth-session-attribute:v1\n" + oversizedBase64)));

    byte[] disallowed = serializeForSession(new java.io.File("not-allowed"));
    assertConversionFailure(
        IllegalStateException.class,
        () ->
            readSessionAttribute(
                sealSessionAttribute(
                    sessionPrefix() + Base64.getEncoder().encodeToString(disallowed))));
  }

  @Test
  void sessionAttributeObjectFilterAllowsExpectedTypesAndRejectsDeepGraphs() throws Exception {
    var integerArray = new int[] {1, 2, 3};
    assertArrayEquals(
        integerArray,
        (int[])
            springSessionConversionService.convert(
                springSessionConversionService.convert(integerArray, byte[].class), Object.class));
    assertEquals(
        new BigDecimal("12.50"),
        springSessionConversionService.convert(
            springSessionConversionService.convert(new BigDecimal("12.50"), byte[].class), Object.class));
    assertArrayEquals(
        new Object[] {"safe"},
        (Object[])
            springSessionConversionService.convert(
                springSessionConversionService.convert(new Object[] {"safe"}, byte[].class), Object.class));

    Object nested = "leaf";
    for (int depth = 0; depth < 40; depth++) nested = new ArrayList<>(List.of(nested));
    byte[] deepGraph = serializeForSession(nested);
    assertConversionFailure(
        IllegalStateException.class,
        () ->
            readSessionAttribute(
                sealSessionAttribute(sessionPrefix() + Base64.getEncoder().encodeToString(deepGraph))));

    var manyReferences = new ArrayList<byte[]>(10_001);
    for (int i = 0; i < 10_001; i++) manyReferences.add(new byte[] {(byte) i});
    byte[] referenceGraph = serializeForSession(manyReferences);
    assertConversionFailure(
        IllegalStateException.class,
        () ->
            readSessionAttribute(
                sealSessionAttribute(sessionPrefix() + Base64.getEncoder().encodeToString(referenceGraph))));
  }

  @Test
  void OPHttpSessionIsEncryptedVersionedAndVisibleFromAnotherRepositoryInstance() {
    var sessions = newSessionRepository();
    Session session = sessions.createSession();
    var evidence =
        new AuthenticationEvidence(
            Instant.parse("2026-10-22T00:00:00Z"),
            List.of("pwd", "webauthn"),
            7,
            new FactorProof("webauthn", Instant.parse("2026-10-22T00:00:00Z"), "credential", true, "uv"),
            "portal-admin-bff");
    session.setAttribute("authentication-evidence", evidence);
    session.setAttribute("sensitive-state", "session-secret-marker");
    var securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(
        UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of()));
    session.setAttribute(
        HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, securityContext);
    @SuppressWarnings("rawtypes") SessionRepository sessionRepository = sessions;
    sessionRepository.save(session);

    byte[] stored =
        jdbc.queryForObject(
            "SELECT attribute_bytes FROM spring_session_attributes "
                + "WHERE session_primary_id = (SELECT primary_id FROM spring_session WHERE session_id = ?) "
                + "AND attribute_name = 'sensitive-state'",
            byte[].class,
            session.getId());
    assertNotNull(stored);
    assertFalse(new String(stored, java.nio.charset.StandardCharsets.UTF_8).contains("session-secret-marker"));
    assertNull(
        jdbc.queryForObject(
            "SELECT principal_name FROM spring_session WHERE session_id = ?",
            String.class,
            session.getId()));

    var secondNode = newSessionRepository();
    @SuppressWarnings("rawtypes") SessionRepository secondNodeRepository = secondNode;
    Session loaded = (Session) secondNodeRepository.findById(session.getId());
    assertNotNull(loaded);
    AuthenticationEvidence restored = loaded.getAttribute("authentication-evidence");
    assertNotNull(restored);
    assertEquals(evidence.authenticatedAt(), restored.authenticatedAt());
    assertEquals(evidence.methods(), restored.methods());
    assertEquals(evidence.securityEpoch(), restored.securityEpoch());
    assertEquals(evidence.primaryClientId(), restored.primaryClientId());
    assertEquals(evidence.factorProof().getMethod(), restored.factorProof().getMethod());
    assertEquals(evidence.factorProof().getVerifiedAt(), restored.factorProof().getVerifiedAt());
    assertEquals(evidence.factorProof().getCredentialId(), restored.factorProof().getCredentialId());
    assertEquals(evidence.factorProof().getUv(), restored.factorProof().getUv());
    assertEquals(evidence.factorProof().getPolicy(), restored.factorProof().getPolicy());
    var restoredSecurityContext =
        (org.springframework.security.core.context.SecurityContext)
            loaded.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
    assertEquals("alice", restoredSecurityContext.getAuthentication().getName());
    assertEquals("session-secret-marker", loaded.getAttribute("sensitive-state"));
    secondNode.destroy();
    sessions.destroy();
  }

  @Test
  void nestedAuthorizationFlowChangesArePersistedAcrossJdbcSessionRequests() {
    var repository = newSessionRepository();
    Session firstRequest = repository.createSession();
    String sessionId = firstRequest.getId();
    var firstServletSession = new RepositoryHttpSession(firstRequest);
    var flow =
        PreAuthContext.start(
            firstServletSession,
            AuthorizeRequest.builder()
                .responseType("code")
                .clientId("shared-session-test")
                .redirectUri("https://client.test/callback")
                .scope("openid")
                .build(),
            null);
    String transactionId = flow.getTransactionId();
    @SuppressWarnings("rawtypes") SessionRepository sessionRepository = repository;
    sessionRepository.save(firstRequest);

    Session loginRequestSession = repository.findById(sessionId);
    assertNotNull(loginRequestSession);
    var loginServletSession = new RepositoryHttpSession(loginRequestSession);
    var loginRequest = new MockHttpServletRequest();
    loginRequest.setSession(loginServletSession);
    loginRequest.setParameter("transaction_id", transactionId);
    var loadedFlow = PreAuthContext.get(loginRequest);
    assertNotNull(loadedFlow);
    loadedFlow.authenticatedAs(loginServletSession, "test-subject");
    sessionRepository.save(loginRequestSession);

    Session continuationSession = repository.findById(sessionId);
    assertNotNull(continuationSession);
    var continuationRequest = new MockHttpServletRequest();
    continuationRequest.setSession(new RepositoryHttpSession(continuationSession));
    continuationRequest.setParameter("transaction_id", transactionId);
    var persistedFlow = PreAuthContext.get(continuationRequest);
    assertNotNull(persistedFlow);
    assertEquals("test-subject", persistedFlow.getUserId());
    assertFalse(persistedFlow.isPasswordRequired());
    Instant recoveryAt = Instant.parse("2026-10-22T00:00:00Z");
    persistedFlow.setMfaOk(true);
    persistedFlow.setPasskeyRecoveryAt(recoveryAt);
    persistedFlow.setPasskeyRecoveryEpoch(9);
    persistedFlow.setConsentOk(true);
    persistedFlow.approveConsent("consent-receipt");
    sessionRepository.save(continuationSession);

    Session nextRequestSession = repository.findById(sessionId);
    assertNotNull(nextRequestSession);
    var nextRequest = new MockHttpServletRequest();
    nextRequest.setSession(new RepositoryHttpSession(nextRequestSession));
    nextRequest.setParameter("transaction_id", transactionId);
    var finalFlow = PreAuthContext.get(nextRequest);
    assertNotNull(finalFlow);
    assertTrue(finalFlow.isMfaOk());
    assertEquals(recoveryAt, finalFlow.getPasskeyRecoveryAt());
    assertEquals(9, finalFlow.getPasskeyRecoveryEpoch());
    assertTrue(finalFlow.isConsentOk());
    assertEquals("consent-receipt", finalFlow.getConsentId());
    finalFlow.setConsentOk(false);
    sessionRepository.save(nextRequestSession);

    Session clearedConsentSession = repository.findById(sessionId);
    assertNotNull(clearedConsentSession);
    var clearedConsentRequest = new MockHttpServletRequest();
    clearedConsentRequest.setSession(new RepositoryHttpSession(clearedConsentSession));
    clearedConsentRequest.setParameter("transaction_id", transactionId);
    var clearedConsentFlow = PreAuthContext.get(clearedConsentRequest);
    assertNotNull(clearedConsentFlow);
    assertFalse(clearedConsentFlow.isConsentOk());
    assertNull(clearedConsentFlow.getConsentId());

    repository.deleteById(sessionId);
  }

  @Test
  void oneAccountKeepsAtMostItsQuotaOfBffSessionsAndTheOldestEndsFirst() {
    Instant now = loginTransactions.now();
    java.util.function.IntFunction<String> open =
        i ->
            bffSessions.create(
                new BffSession(
                    "quota-subject", "quota-sid-" + i, null, null, List.of(), now, null, "csrf",
                    now.minusSeconds(100 - i), now, now.plusSeconds(3600)));
    String oldest = open.apply(0);
    for (int i = 1; i < BffSessionStore.MAX_SESSIONS_PER_SUBJECT; i++) open.apply(i);
    String other =
        bffSessions.create(
            new BffSession(
                "quota-other", "quota-other-sid", null, null, List.of(), now, null, "csrf", now,
                now, now.plusSeconds(3600)));
    assertTrue(bffSessions.find(oldest).isPresent());
    String newest = open.apply(50);
    assertTrue(bffSessions.find(oldest).isEmpty());
    assertTrue(bffSessions.find(newest).isPresent());
    assertTrue(bffSessions.find(other).isPresent());
    assertEquals(
        BffSessionStore.MAX_SESSIONS_PER_SUBJECT,
        bffSessions.deleteBySub("quota-subject"));
    bffSessions.delete(other);
  }

  @Test
  void BffSessionAndLoginTransactionAreEncryptedAndSingleUseAcrossInstances() {
    jdbc.update("DELETE FROM auth_bff_login_transaction");
    Instant now = loginTransactions.now();
    String cookie =
        bffSessions.create(
            new BffSession(
                "subject-1",
                "op-sid-1",
                "alice",
                "Alice",
                List.of("pwd", "webauthn"),
                now,
                new BffSession.Tokens(
                    "access-token-secret", now.plusSeconds(300), "refresh-token-secret", "id-token-secret"),
                "csrf-secret",
                now,
                now,
                now.plus(Duration.ofHours(8))));
    String payload = jdbc.queryForObject("SELECT payload FROM auth_bff_session", String.class);
    assertTrue(payload.startsWith("enc:v2:"));
    assertFalse(payload.contains("refresh-token-secret"));
    assertEquals(
        keyHasher.bffSessionId("op-sid-1"),
        jdbc.queryForObject("SELECT sid_hash FROM auth_bff_session", String.class));
    assertEquals(
        keyHasher.bffSubject("subject-1"),
        jdbc.queryForObject("SELECT sub_hash FROM auth_bff_session", String.class));
    BffSession loaded = bffSessions.find(cookie).orElseThrow();
    assertEquals("refresh-token-secret", loaded.tokens().refreshToken());
    BffSession updated =
        bffSessions
            .update(
                cookie,
                session ->
                    new BffSession(
                        session.sub(),
                        session.sid(),
                        session.preferredUsername(),
                        session.name(),
                        session.amr(),
                        session.authTime(),
                        new BffSession.Tokens(
                            "access-2", now.plusSeconds(120), "refresh-2", "id-2"),
                        session.csrfToken(),
                        session.createdAt(),
                        session.lastSeenAt(),
                        session.expiresAt()))
            .orElseThrow();
    assertEquals("refresh-2", updated.tokens().refreshToken());
    String rotated = bffSessions.rotate(cookie).orElseThrow();
    assertTrue(bffSessions.find(cookie).isEmpty());
    assertTrue(bffSessions.find(rotated).isPresent());
    bffSessions.delete(rotated);
    assertTrue(bffSessions.find(rotated).isEmpty());

    String sidSession =
        bffSessions.create(
            new BffSession(
                "subject-1",
                "op-sid-1",
                null,
                null,
                List.of(),
                now,
                null,
                "csrf",
                now,
                now,
                now.plusSeconds(3600)));
    assertEquals(1, bffSessions.deleteBySid("op-sid-1"));
    assertTrue(bffSessions.find(sidSession).isEmpty());
    String subjectSession =
        bffSessions.create(
            new BffSession(
                "subject-1",
                null,
                null,
                null,
                List.of(),
                now,
                null,
                "csrf",
                now,
                now,
                now.plusSeconds(3600)));
    assertEquals(1, bffSessions.deleteBySub("subject-1"));
    assertTrue(bffSessions.find(subjectSession).isEmpty());

    String expiredSession =
        bffSessions.create(
            new BffSession(
                "subject-expired",
                null,
                null,
                null,
                List.of(),
                now,
                null,
                "csrf",
                now,
                now.minus(Duration.ofHours(1)),
                now.plusSeconds(3600)));
    assertTrue(bffSessions.find(expiredSession).isEmpty());

    BffLoginTransactions.Transaction tx =
        new BffLoginTransactions.Transaction("state-secret", "nonce-secret", "pkce-secret", "/", false, loginTransactions.now());
    String transactionId = loginTransactions.start(keyHasher.bffLoginSource("192.0.2.1"), tx);
    String transactionPayload =
        jdbc.queryForObject("SELECT payload FROM auth_bff_login_transaction", String.class);
    assertTrue(transactionPayload.startsWith("enc:v2:"));
    assertFalse(transactionPayload.contains("pkce-secret"));
    var secondInstance = new JdbcBffLoginTransactions(jdbc, codec);
    assertTrue(loginTransactions.consume("invalid").isEmpty());
    assertEquals(
        tx,
        transactions.execute(status -> secondInstance.consume(transactionId).orElseThrow()));
    assertTrue(loginTransactions.consume(transactionId).isEmpty());
    var expiredTx =
        new BffLoginTransactions.Transaction(
            "state-expired",
            "nonce",
            "verifier",
            "/",
            false,
            loginTransactions.now().minus(BffLoginTransactions.LIFETIME));
    String expiredTransactionId = loginTransactions.start(keyHasher.bffLoginSource("192.0.2.1"), expiredTx);
    assertTrue(loginTransactions.consume(expiredTransactionId).isEmpty());
    loginTransactions.purgeExpired();
  }

  @Test
  void jdbcBffStoresRejectMalformedIdsAndExpireIdleSessions() {
    assertTrue(bffSessions.find(null).isEmpty());
    assertTrue(bffSessions.find("invalid").isEmpty());
    assertTrue(bffSessions.rotate("invalid").isEmpty());
    assertTrue(bffSessions.update("invalid", java.util.function.UnaryOperator.identity()).isEmpty());
    bffSessions.delete(null);
    bffSessions.delete("invalid");
    assertEquals(0, bffSessions.deleteBySid(null));
    assertEquals(0, bffSessions.deleteBySub(null));

    Instant now = loginTransactions.now();
    String idleSession =
        bffSessions.create(
            new BffSession(
                "idle-subject",
                null,
                null,
                null,
                List.of(),
                now,
                null,
                "csrf",
                now,
                now.minus(Duration.ofHours(2)),
                now.plus(Duration.ofHours(1))));
    assertTrue(bffSessions.find(idleSession).isEmpty());
    assertEquals(
        0,
        jdbc.queryForObject("SELECT COUNT(*) FROM auth_bff_session", Integer.class));
  }

  @Test
  void jdbcBffPurgesByEachSessionsIdleDeadlineCappedByTheEnvironment() {
    Instant now = loginTransactions.now();
    String longId = bffSessions.create(new BffSession("profile-long", "sid", null, null,
        List.of(), null, null, "csrf", now.minusSeconds(7200), now.minusSeconds(600),
        now.plusSeconds(7200), 1200L));
    String shortId = bffSessions.create(new BffSession("profile-short", "sid", null, null,
        List.of(), null, null, "csrf", now.minusSeconds(120), now.minusSeconds(60),
        now.plusSeconds(7200), 60L));
    // DA-33: a profile longer than the environment's 30 minutes is cut to them.
    String cappedId = bffSessions.create(new BffSession("profile-capped", "sid", null, null,
        List.of(), null, null, "csrf", now.minusSeconds(7200), now.minusSeconds(3600),
        now.plusSeconds(7200), 7200L));
    ((es.construk.authserver.bff.JdbcBffSessionStore)
        org.springframework.test.util.AopTestUtils.getTargetObject(bffSessions)).purgeExpired();
    assertTrue(bffSessions.find(shortId).isEmpty());
    assertTrue(bffSessions.find(cappedId).isEmpty());
    var longSession = bffSessions.find(longId).orElseThrow();
    assertEquals(1200L, longSession.idleTimeoutSeconds());
    String rotated = bffSessions.rotate(longId).orElseThrow();
    assertEquals(1200L, bffSessions.find(rotated).orElseThrow().idleTimeoutSeconds());
    assertTrue(bffSessions.find(longId).isEmpty());
    bffSessions.delete(rotated);
  }

  @Test
  void jdbcBffReadsPayloadsWrittenBeforeTheIdleTimeoutFieldExisted() {
    Instant now = loginTransactions.now();
    String raw = bffSessions.create(new BffSession("legacy-bff", null, null, null, List.of(),
        null, null, "csrf", now, now, now.plusSeconds(3600)));
    String hash = es.construk.authserver.util.TokenDigests.digest(raw);
    var payload = java.util.Map.<String, Object>of("sub", "legacy-bff", "amr", List.of(),
        "csrfToken", "csrf", "createdAt", now, "lastSeenAt", now, "expiresAt", now.plusSeconds(3600));
    jdbc.update("UPDATE auth_bff_session SET payload = ?, idle_expires_at = NULL WHERE session_hash = ?",
        codec.seal(payload, "bff-session/v1", "auth-server:bff-session:v1:" + hash), hash);
    var restored = bffSessions.find(raw).orElseThrow();
    assertNull(restored.idleTimeoutSeconds());
    assertEquals("legacy-bff", restored.sub());
    assertNotNull(jdbc.queryForObject(
        "SELECT idle_expires_at FROM auth_bff_session WHERE session_hash = ?", java.sql.Timestamp.class, hash));
    bffSessions.delete(raw);
  }

  @Test
  void jdbcLoginTransactionsRejectMalformedMissingAndUnsupportedTransactions() {
    jdbc.update("DELETE FROM auth_bff_login_transaction");
    assertTrue(loginTransactions.consume(null).isEmpty());
    assertTrue(loginTransactions.consume("invalid").isEmpty());
    assertTrue(loginTransactions.consume("A".repeat(44)).isEmpty());

    String missingId = credential((byte) 0);
    assertTrue(loginTransactions.consume(missingId).isEmpty());

    String unsupportedId = credential((byte) 1);
    Instant now = loginTransactions.now();
    jdbc.update(
        "INSERT INTO auth_bff_login_transaction "
            + "(transaction_hash, payload, payload_version, started_at, expires_at) "
            + "VALUES (?, ?, 2, ?, ?)",
        TokenDigests.digest(unsupportedId),
        "encrypted-payload-placeholder",
        java.sql.Timestamp.from(now),
        java.sql.Timestamp.from(now.plusSeconds(60)));
    assertTrue(loginTransactions.consume(unsupportedId).isEmpty());
    assertEquals(
        0,
        jdbc.queryForObject("SELECT COUNT(*) FROM auth_bff_login_transaction", Integer.class));
  }

  @Test
  void jdbcLoginTransactionsIsolatePendingSourceBudgets() {
    jdbc.update("DELETE FROM auth_bff_login_transaction");
    String sourceA = keyHasher.bffLoginSource("192.0.2.1");
    String sourceB = keyHasher.bffLoginSource("192.0.2.2");
    Instant now = loginTransactions.now();
    var tx = new BffLoginTransactions.Transaction("s", "n", "v", "/", false, now);
    var ids = new ArrayList<String>();
    for (int i = 0; i < BffLoginTransactions.MAX_PENDING_PER_SOURCE; i++)
      ids.add(loginTransactions.start(sourceA, tx));
    assertTrue(assertThrows(BffLoginTransactions.CapacityExceededException.class,
        () -> loginTransactions.start(sourceA, tx)).sourceLimit());
    assertNotNull(loginTransactions.start(sourceB, tx));
    assertEquals(tx, loginTransactions.consume(ids.get(0)).orElseThrow());
    assertNotNull(loginTransactions.start(sourceA, tx));
    jdbc.update("UPDATE auth_bff_login_transaction SET expires_at = ? WHERE source_hash = ?",
        java.sql.Timestamp.from(now.minusSeconds(1)), sourceA);
    assertNotNull(loginTransactions.start(sourceA, tx));
    assertThrows(IllegalArgumentException.class, () -> loginTransactions.start(null, tx));
  }

  @Test
  @org.junit.jupiter.api.condition.EnabledIfSystemProperty(
      named = "audit.jdbc.url", matches = "jdbc:postgresql:.*")
  void jdbcRateLimitCapacityIsBoundedWithoutEvictingActiveBudgets() {
    String first = keyHasher.rateLimitKey("account:alice:/login");
    String second = keyHasher.rateLimitKey("account:bob:/login");
    String third = keyHasher.rateLimitKey("account:carol:/login");

    assertTrue(rateLimits.allow(first, 10, Duration.ofMinutes(1)));
    assertTrue(rateLimits.allow(second, 10, Duration.ofMinutes(1)));
    assertFalse(rateLimits.allow(third, 10, Duration.ofMinutes(1)));
    assertTrue(rateLimits.allow(first, 10, Duration.ofMinutes(1)));
    assertEquals(2, rateLimits.trackedKeys());
  }

  @Test
  @org.junit.jupiter.api.condition.EnabledIfSystemProperty(
      named = "audit.jdbc.url", matches = "jdbc:postgresql:.*")
  void atomicRateLimitIsSharedBetweenTwoJdbcStoresAndStoresOnlyHmacKeys() {
    var secondNode = new JdbcRateLimitStore(new JdbcTemplate(dataSource));
    String digest = keyHasher.rateLimitKey("account:alice:/login");
    assertEquals(64, digest.length());
    for (int i = 0; i < 10; i++) assertTrue(rateLimits.allow(digest, 10, Duration.ofMinutes(1)));
    var denied = secondNode.check(digest, 10, Duration.ofMinutes(1));
    assertFalse(denied.allowed());
    assertTrue(denied.retryAfterSeconds() > 0 && denied.retryAfterSeconds() <= 60);
    String stored = jdbc.queryForObject("SELECT bucket_hash FROM auth_rate_limit_bucket", String.class);
    assertEquals(digest, stored);
  }

  @Test
  @org.junit.jupiter.api.condition.EnabledIfSystemProperty(
      named = "audit.jdbc.url", matches = "jdbc:postgresql:.*")
  void authorizationSessionLockSerializesTwoNodesAndReleasesWithTheConnection() throws Exception {
    var firstNode =
        new es.construk.authserver.web.JdbcAuthorizationSessionLockManager(
            dataSource, keyHasher, Duration.ofSeconds(2));
    var secondNode =
        new es.construk.authserver.web.JdbcAuthorizationSessionLockManager(
            dataSource, keyHasher, Duration.ofSeconds(2));
    var pool = Executors.newSingleThreadExecutor();
    var waiting = new CountDownLatch(1);
    Future<Boolean> secondRequest;
    try {
      try (var firstRequest = firstNode.acquire("shared-op-session")) {
        secondRequest =
            pool.submit(
                () -> {
                  waiting.countDown();
                  try (var ignored = secondNode.acquire("shared-op-session")) {
                    return true;
                  }
                });
        assertTrue(waiting.await(1, TimeUnit.SECONDS));
        Thread.sleep(100);
        assertFalse(secondRequest.isDone(), "the second node must wait before reading the session");
      }
      assertTrue(secondRequest.get(120, TimeUnit.SECONDS));
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @org.junit.jupiter.api.condition.EnabledIfSystemProperty(
      named = "audit.jdbc.url", matches = "jdbc:postgresql:.*")
  void authorizationSessionLockTimesOutWithoutTakingTheSession() {
    var firstNode =
        new es.construk.authserver.web.JdbcAuthorizationSessionLockManager(
            dataSource, keyHasher, Duration.ofSeconds(2));
    var impatientNode =
        new es.construk.authserver.web.JdbcAuthorizationSessionLockManager(
            dataSource, keyHasher, Duration.ofMillis(100));

    try (var held = firstNode.acquire("busy-op-session")) {
      assertThrows(
          es.construk.authserver.web.JdbcAuthorizationSessionLockManager.LockTimeoutException.class,
          () -> impatientNode.acquire("busy-op-session"));
    }
  }

  private JdbcIndexedSessionRepository newSessionRepository() {
    var repository = new JdbcIndexedSessionRepository(new JdbcTemplate(dataSource), transactions);
    repository.setConversionService(springSessionConversionService);
    sessionCustomizer.customize(repository);
    repository.afterPropertiesSet();
    return repository;
  }

  private static final class RepositoryHttpSession extends MockHttpSession {
    private final Session session;

    private RepositoryHttpSession(Session session) {
      this.session = session;
    }

    @Override
    public Object getAttribute(String name) {
      return session.getAttribute(name);
    }

    @Override
    public java.util.Enumeration<String> getAttributeNames() {
      return java.util.Collections.enumeration(session.getAttributeNames());
    }

    @Override
    public void setAttribute(String name, Object value) {
      session.setAttribute(name, value);
    }

    @Override
    public void removeAttribute(String name) {
      session.removeAttribute(name);
    }

    @Override
    public String getId() {
      return session.getId();
    }

    @Override
    public long getCreationTime() {
      return session.getCreationTime().toEpochMilli();
    }

    @Override
    public long getLastAccessedTime() {
      return session.getLastAccessedTime().toEpochMilli();
    }

    @Override
    public int getMaxInactiveInterval() {
      return Math.toIntExact(session.getMaxInactiveInterval().toSeconds());
    }

    @Override
    public void setMaxInactiveInterval(int interval) {
      session.setMaxInactiveInterval(Duration.ofSeconds(interval));
    }
  }

  private byte[] sealSessionAttribute(String plaintext) {
    return envelope
        .seal(plaintext, "auth-server:http-session-attribute:v1")
        .getBytes(StandardCharsets.UTF_8);
  }

  private Object readSessionAttribute(byte[] encoded) {
    return springSessionConversionService.convert(encoded, Object.class);
  }

  private static String sessionPrefix() {
    return "auth-session-attribute:v1\n";
  }

  private static byte[] serializeForSession(Object value) throws Exception {
    var bytes = new ByteArrayOutputStream();
    try (var output = new ObjectOutputStream(bytes)) {
      output.writeObject(value);
    }
    return bytes.toByteArray();
  }

  private static String credential(byte fill) {
    byte[] bytes = new byte[32];
    java.util.Arrays.fill(bytes, fill);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static void assertConversionFailure(
      Class<? extends RuntimeException> causeType,
      org.junit.jupiter.api.function.Executable conversion) {
    ConversionFailedException failure =
        assertThrows(ConversionFailedException.class, conversion);
    assertInstanceOf(causeType, failure.getCause());
  }
}
