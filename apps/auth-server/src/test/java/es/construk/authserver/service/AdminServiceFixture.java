package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.*;
import jakarta.persistence.EntityManager;
import java.util.*;
import org.junit.jupiter.api.*;
import org.mockito.*;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

abstract class AdminServiceFixture {
  @org.mockito.Spy es.construk.authserver.config.OidcProperties oidcProperties = new es.construk.authserver.config.OidcProperties();
  @Mock AppBlockService appBlocks;
  @Mock UserLifecycleEvents lifecycleEvents;
  @Mock RoleCatalogService roleCatalog;
  @Mock EntityManager entityManager;
  @Mock PrivilegeChangeNotice privilegeNotice;
  @Mock AppRepository apps;
  @Mock ClientRepository clients;
  @Mock ClientJwksValidator clientJwksValidator;
  @Mock AudienceRepository audiences;
  @Mock EndpointPolicyRepository policies;
  @Mock RoleRepository roles;
  @Mock RolePermissionRepository permissions;
  @Mock ClientAudienceRepository bindings;
  @Mock es.construk.authserver.jpa.repository.ClientAttributeRepository clientAttributes;
  @Mock AppAdminUserRepository managers;
  @Mock UserRepository users;
  @Mock UserRoleRepository userRoles;
  @Mock es.construk.authserver.jpa.repository.UserGroupRepository userGroups;
  @Mock UserAppStateRepository states;
  @Mock TokenRepository tokens;
  @Mock es.construk.authserver.jpa.repository.ServiceAccessTokenRepository serviceTokens;
  @Mock TokenFamilyRepository families;
  @Mock OpSessionRepository opSessions;
  @Mock AuthCodeRepository codes;
  @Mock ConsentRepository consents;
  @Mock AuditLogService audit;
  @Mock AppManagementAccessService access;
  @Mock PairwiseSubjectService pairwiseSubjects;
  @Mock IdTokenSigningAlgorithms idTokenSigningAlgorithms;
  @Mock PasswordEncoder encoder;
  @Mock PasswordStrengthService strength;
  @Mock PasswordHistoryService history;
  @Mock AuthorizationRevocationService revocation;
  @Mock GrantLifecycleService grants;
  @Mock ScopeSettingsCleanup scopeSettings;
  AutoCloseable mocks;
  App app;
  Client client;
  Audience audience;
  User user;

  @BeforeEach
  void fixture() {
    mocks = MockitoAnnotations.openMocks(this);
    app = app(1L, "APP");
    client = new Client("client");
    client.setApp(app);
    audience = new Audience();
    audience.setId(2L);
    audience.setApp(app);
    audience.setAud("AUD");
    user = new User();
    user.setUserId("user");
    user.setUsername("alice");
    user.setEmail("alice@example.test");
    when(apps.findByCode("APP")).thenReturn(Optional.of(app));
    when(apps.findByCodeForUpdate("APP")).thenReturn(Optional.of(app));
    when(clients.findById("client")).thenReturn(Optional.of(client));
    when(clients.findByClientIdForUpdate("client")).thenReturn(Optional.of(client));
    when(audiences.findById(2L)).thenReturn(Optional.of(audience));
    when(users.findById("user")).thenReturn(Optional.of(user));
    when(users.findByUserIdForUpdate("user")).thenReturn(Optional.of(user));
    when(apps.save(any())).thenAnswer(i -> i.getArgument(0));
    when(clients.save(any())).thenAnswer(i -> i.getArgument(0));
    when(audiences.save(any()))
        .thenAnswer(
            i -> {
              Audience a = i.getArgument(0);
              if (a.getId() == null) a.setId(2L);
              return a;
            });
    when(policies.save(any()))
        .thenAnswer(
            i -> {
              EndpointPolicy p = i.getArgument(0);
              if (p.getId() == null) p.setId(3L);
              return p;
            });
    when(users.save(any()))
        .thenAnswer(
            i -> {
              User u = i.getArgument(0);
              if (u.getUserId() == null) u.setUserId("created");
              return u;
            });
    when(encoder.encode(anyString())).thenAnswer(i -> "hash:" + i.getArgument(0));
    when(strength.generate()).thenReturn("GeneratedPassword123!");
    when(idTokenSigningAlgorithms.normalize(isNull())).thenReturn("RS256");
    when(idTokenSigningAlgorithms.normalize(anyString()))
        .thenAnswer(
            invocation -> {
              String value = invocation.getArgument(0);
              String algorithm = value == null || value.isBlank() ? "RS256" : value.trim().toUpperCase();
              if (!IdTokenSigningAlgorithms.SUPPORTED.contains(algorithm))
                throw new IllegalArgumentException("unsupported algorithm");
              return algorithm;
            });
    when(idTokenSigningAlgorithms.available(anyString())).thenReturn(true);
  }

  @AfterEach
  void closeFixture() throws Exception {
    org.springframework.security.core.context.SecurityContextHolder.clearContext();
    mocks.close();
  }

  static App app(long id, String code) {
    App a = new App();
    a.setId(id);
    a.setCode(code);
    a.setName(code);
    return a;
  }

  static void status(int expected, org.junit.jupiter.api.function.Executable action) {
    assertEquals(
        expected, assertThrows(ResponseStatusException.class, action).getStatusCode().value());
  }

  Role role(long id, String name) {
    Role r = new Role();
    r.setId(id);
    r.setName(name);
    r.setApp(app);
    return r;
  }

  TokenFamily family(String id) {
    var grant = new AuthorizationGrant();
    grant.setId("grant-" + id);
    grant.setUser(user);
    grant.setClient(client);
    grant.setScopes("openid");
    grant.setExpiresAt(java.time.Instant.now().plusSeconds(3600));
    var family = new TokenFamily();
    family.setId(id);
    family.setGrant(grant);
    family.setLastUsedAt(java.time.Instant.now());
    family.setExpiresAt(grant.getExpiresAt());
    family.setRefreshExpiresAt(grant.getExpiresAt());
    return family;
  }

  EndpointPolicy policy() {
    EndpointPolicy p = new EndpointPolicy();
    p.setId(3L);
    p.setAudience(audience);
    p.setHttpMethod(HttpMethodPolicy.GET);
    p.setPathPattern("/api/**");
    return p;
  }
}
