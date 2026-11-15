package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.KeyEncryptionService;
import es.construk.authserver.service.*;
import es.construk.authserver.util.TokenDigests;
import es.construk.sendmail.EmailClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(
    properties = {
      "spring.datasource.url=${audit.jdbc.url:jdbc:h2:mem:auth-audit;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE;LOCK_TIMEOUT=10000}",
      "spring.datasource.driver-class-name=${audit.jdbc.driver:org.h2.Driver}",
      "spring.datasource.username=${audit.jdbc.username:sa}",
      "spring.datasource.password=${audit.jdbc.password:}",
      "spring.jpa.hibernate.ddl-auto=${audit.jdbc.ddl:create-drop}",
      "app.pepper=test-only-audit-pepper-with-32-characters",
      "app.key-encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "oidc.issuer=https://auth.test/auth-server",
      "oidc.allowed-origins=https://client.test",
      "oidc.client-id-metadata-document-urls=https://openclaw.example/.well-known/consgest-mcp.json",
      "sendmail.smtp.host=127.0.0.1",
      "sendmail.smtp.username=test",
      "sendmail.smtp.password=test",
      "logging.level.root=WARN",
      "identity.outbox.worker-enabled=false",
      // Tests invoke RetentionService.run() directly; prevent scheduled cleanup from racing fixtures.
      "retention.enabled=false"
    })
@AutoConfigureMockMvc
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
abstract class SecurityFlowTestSupport {
  @Autowired es.construk.authserver.web.RateLimitStore rateLimitStore;
  @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;

  @BeforeEach
  void createTablesWithoutEntity() {
    // Written through JDBC only, so Hibernate does not create it for the in-memory database.
    jdbc.execute(
        "CREATE TABLE IF NOT EXISTS oidc_federated_logout_replay ("
            + "id varchar(64) PRIMARY KEY, expires_at timestamp(6) with time zone NOT NULL)");
  }

  @BeforeEach
  void isolateRequestLimits() {
    // Each test models an independent client; production limits remain covered in filter tests.
    if (rateLimitStore instanceof es.construk.authserver.web.InMemoryRateLimitStore memory) {
      memory.clear();
    } else {
      jdbc.update("DELETE FROM auth_rate_limit_bucket");
    }
  }

  @MockitoBean EmailClient mail;
  @MockitoBean es.construk.authserver.service.FederationHttp federationHttp;
  @Autowired MockMvc mvc;
  @Autowired PasswordEncoder passwords;
  @Autowired AppRepository apps;
  @Autowired ClientRepository clients;
  @Autowired UserRepository users;
  @Autowired AuthCodeRepository codes;
  @Autowired TokenRepository tokens;
  @Autowired TokenFamilyRepository families;
  @Autowired AudienceRepository audiences;
  @Autowired es.construk.authserver.jpa.repository.ServiceAccessTokenRepository serviceTokens;
  @Autowired KeyRepository keys;
  @Autowired AdminKeyService keyService;
  @Autowired TokenService tokenService;
  @Autowired OpaqueTokenIntrospector introspector;
  @Autowired TokenIntrospectionService tokenIntrospection;
  @Autowired UserService userService;
  @Autowired UserRoleRepository userRoles;
  @Autowired RoleRepository roles;
  @Autowired OperationalLockRepository operationalLocks;
  @Autowired AdminAppService adminApps;
  @Autowired ClientAudienceRepository clientAudiences;
  @Autowired ConsentRepository consents;
  @Autowired AdminConsentService consentService;
  @Autowired AuthorizationService authorizationService;
  @Autowired KeyEncryptionService keyEncryption;

  record Fixture(Client client, User user, String code, String verifier) {}

  @BeforeAll
  void signingKey() {
    if (!operationalLocks.existsById("signing_keys"))
      operationalLocks.save(new OperationalLock("signing_keys"));
    if (keys.count() == 0) keyService.create(new KeyCreateRequest("RS256", true, true));
  }

  Fixture fixture(boolean confidential) throws Exception {
    String suffix = UUID.randomUUID().toString();
    App app = new App();
    app.setCode("APP-" + suffix);
    app.setName("Test app");
    app = apps.save(app);
    Audience aud = new Audience();
    aud.setApp(app);
    aud.setAud(app.getCode());
    audiences.save(aud);
    Client client = new Client("client-" + suffix);
    client.setApp(app);
    client.setRequirePkce(true);
    client.setConfidential(confidential);
    if (confidential) client.setClientSecretHash(passwords.encode("client-secret"));
    for (String grant : new String[] {"authorization_code", "refresh_token"}) {
      ClientGrantType g = new ClientGrantType();
      g.setClient(client);
      g.setGrantType(grant);
      client.getAllowedGrantTypes().add(g);
    }
    for (String scope : new String[] {"openid", "profile", "email", "offline_access"}) {
      ClientScope s = new ClientScope();
      s.setClient(client);
      s.setScope(scope);
      client.getAllowedScopes().add(s);
    }
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setClient(client);
    redirect.setUri("https://client.test/cb");
    client.getRedirectUris().add(redirect);
    clients.save(client);
    User user = new User();
    user.setUsername("user-" + suffix);
    user.setEmail("user-" + suffix + "@test.local");
    user.setPasswordHash(passwords.encode("TestPassword123!"));
    user.setPasswordChangedAt(Instant.now());
    user = users.save(user);
    String rawCode = randomCredential(), verifier = randomCredential();
    AuthCode code = new AuthCode();
    code.setCode(TokenDigests.digest(rawCode));
    code.setClient(client);
    code.setUser(user);
    code.setCodeChallenge(
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII))));
    code.setCodeChallengeMethod("S256");
    code.setRedirectUri("https://client.test/cb");
    code.setNonce("nonce");
    code.setState("state");
    code.setScopes("openid profile email offline_access");
    code.setExpiresAt(Instant.now().plusSeconds(120));
    codes.save(code);
    return new Fixture(client, user, rawCode, verifier);
  }

  static String randomCredential() {
    byte[] bytes = new byte[64];
    new java.security.SecureRandom().nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  Map<String, Object> exchange(Fixture f) {
    return tokenService.exchangeCodeForTokens(
        clientAuthorization(f.client(), "client-secret"),
        f.code(),
        "https://client.test/cb",
        f.client().getClientId(),
        null,
        f.verifier());
  }

  String clientAuthorization(Client client, String secret) {
    if (!client.isConfidential()) return null;
    return "Basic "
        + Base64.getEncoder()
            .encodeToString(
                (client.getClientId() + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }

  static String transactionId(String location) {
    String id =
        org.springframework.web.util.UriComponentsBuilder.fromUriString(location)
            .build()
            .getQueryParams()
            .getFirst("transaction_id");
    assertNotNull(id, location);
    return id;
  }

  String beginLogin(Fixture f, MockHttpSession session) throws Exception {
    return mvc.perform(
            get("/auth-server/authorize")
                .contextPath("/auth-server")
                .session(session)
                .param("response_type", "code")
                .param("client_id", f.client().getClientId())
                .param("redirect_uri", "https://client.test/cb")
                .param("scope", "openid profile email offline_access")
                .param(
                    "code_challenge",
                    codes.findById(TokenDigests.digest(f.code())).orElseThrow().getCodeChallenge())
                .param("code_challenge_method", "S256"))
        .andExpect(status().isFound())
        .andReturn()
        .getResponse()
        .getRedirectedUrl();
  }

  org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder loginFor(
      Fixture f, MockHttpSession session, String location) {
    return post("/auth-server/login")
        .contextPath("/auth-server")
        .servletPath("/login")
        .session(session)
        .with(csrf())
        .param("transaction_id", transactionId(location))
        .param("username", f.user().getUsername())
        .param("password", "TestPassword123!");
  }
}
