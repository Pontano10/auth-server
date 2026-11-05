package es.construk.authserver;

import es.construk.AuthServerApplication;
import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.TemporaryPasswordSupport;
import es.construk.authserver.service.AdminCoordinateCardService;
import es.construk.authserver.service.AdminKeyService;
import es.construk.sendmail.EmailClient;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

/** Runs only on the test classpath against an isolated test DB and a mocked mail adapter. */
public final class BrowserE2eServer {
  @TestConfiguration(proxyBeanMethods = false)
  public static class TestMail {
    @Bean
    @Primary
    EmailClient browserFixtureEmail(
        @org.springframework.beans.factory.annotation.Value("${browser-fixture.output}")
            String directory) {
      var client = org.mockito.Mockito.mock(EmailClient.class);
      org.mockito.Mockito.when(client.send(org.mockito.ArgumentMatchers.any()))
          .thenAnswer(
              invocation -> {
                es.construk.sendmail.EmailRequest request = invocation.getArgument(0);
                String html =
                    switch (request.getBody()) {
                      case es.construk.sendmail.body.HtmlBody body -> body.getHtml();
                      case es.construk.sendmail.body.AlternativeBody body -> body.getHtml();
                      default -> null;
                    };
                if (html != null) {
                  var match =
                      java.util.regex.Pattern.compile(
                              "<code[^>]*>([a-f0-9-]{36}[.][A-Za-z0-9_-]{43})</code>")
                          .matcher(html);
                  if (match.find()) {
                    String recipient = request.getTo().getFirst();
                    if (recipient.equals("recovery@example.test")
                        || recipient.equals("recovery-mfa@example.test"))
                      Files.writeString(
                          Path.of(directory)
                              .resolve(
                                  "mail-"
                                      + recipient.substring(0, recipient.indexOf('@'))
                                      + ".txt"),
                          match.group(1));
                  }
                }
                return es.construk.sendmail.EmailResult.success("fixture", "accepted");
              });
      return client;
    }
  }

  /** Reports only presence booleans to diagnose shared-session behavior in the isolated harness. */
  @org.springframework.web.bind.annotation.RestController
  public static class BrowserSessionDiagnosticsController {
    private final es.construk.authserver.service.AuthorizationService authorizationService;
    private final org.springframework.jdbc.core.JdbcTemplate jdbc;
    private final boolean sharedJdbc;

    BrowserSessionDiagnosticsController(
        es.construk.authserver.service.AuthorizationService authorizationService,
        org.springframework.jdbc.core.JdbcTemplate jdbc,
        @org.springframework.beans.factory.annotation.Value("${app.shared-state.mode:memory}")
            String sharedStateMode) {
      this.authorizationService = authorizationService;
      this.jdbc = jdbc;
      this.sharedJdbc = "jdbc".equals(sharedStateMode);
    }

    @org.springframework.web.bind.annotation.GetMapping("/portal-admin/e2e-session-state")
    java.util.Map<String, Boolean> state(jakarta.servlet.http.HttpServletRequest request) {
      var session = request.getSession(false);
      String requestedSessionId = request.getRequestedSessionId();
      boolean sessionRecordPresent = false;
      boolean sessionRecordUnexpired = false;
      if (sharedJdbc && requestedSessionId != null) {
        sessionRecordPresent =
            Boolean.TRUE.equals(
                jdbc.queryForObject(
                    "SELECT EXISTS (SELECT 1 FROM SPRING_SESSION WHERE SESSION_ID = ?)",
                    Boolean.class,
                    requestedSessionId));
        sessionRecordUnexpired =
            Boolean.TRUE.equals(
                jdbc.queryForObject(
                    "SELECT EXISTS (SELECT 1 FROM SPRING_SESSION "
                        + "WHERE SESSION_ID = ? AND EXPIRY_TIME > ?)",
                    Boolean.class,
                    requestedSessionId,
                    System.currentTimeMillis()));
      }
      var authentication =
          org.springframework.security.core.context.SecurityContextHolder.getContext()
              .getAuthentication();
      boolean authenticated =
          authentication != null
              && authentication.isAuthenticated()
              && !(authentication
                  instanceof
                  org.springframework.security.authentication.AnonymousAuthenticationToken);
      boolean principalCurrent = false;
      if (authenticated) {
        try {
          authorizationService.getLoggedUserIdOrThrow();
          principalCurrent = true;
        } catch (RuntimeException ignored) {
          // The diagnostic deliberately reports a boolean and never exposes identity details.
        }
      }
      return java.util.Map.of(
          "sessionPresent", session != null,
          "requestedSessionIdPresent", requestedSessionId != null,
          "sessionRecordPresent", sessionRecordPresent,
          "sessionRecordUnexpired", sessionRecordUnexpired,
          "authenticated", authenticated,
          "principalCurrent", principalCurrent,
          "authenticationEvidencePresent",
              es.construk.authserver.web.AuthenticationEvidence.get(session) != null,
          "opSessionReferencePresent",
              session != null
                  && session.getAttribute(es.construk.authserver.service.OpSessionManager.class.getName())
                      != null);
    }
  }

  public static void main(String[] args) throws Exception {
    int port = Integer.parseInt(args[0]);
    Path output = Path.of(args[1]).toAbsolutePath().normalize();
    Path bundle = output.resolve("static");
    Files.createDirectories(bundle);
    boolean passkeys = "true".equals(System.getenv("AUTH_E2E_PASSKEYS"));
    boolean secureCookies = passkeys || "true".equals(System.getenv("AUTH_E2E_SECURE_COOKIES"));
    String configuredOrigin = System.getenv("AUTH_E2E_ORIGIN");
    String origin =
        configuredOrigin != null
            ? configuredOrigin
            : (passkeys ? "https://localhost:" : "http://127.0.0.1:") + port;
    String databaseUrl =
        System.getenv()
            .getOrDefault(
                "AUTH_E2E_DATABASE_URL",
                "jdbc:h2:mem:browser-e2e;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE");
    boolean sharedJdbc =
        "jdbc".equals(System.getenv().getOrDefault("AUTH_E2E_SHARED_STATE_MODE", "memory"));
    boolean postgres = databaseUrl.startsWith("jdbc:postgresql:");
    boolean skipSeed = "true".equals(System.getenv("AUTH_E2E_SKIP_SEED"));
    if (sharedJdbc != postgres || (skipSeed && !sharedJdbc))
      throw new IllegalArgumentException(
          "Shared E2E nodes require PostgreSQL; only later nodes skip seeding");
    String contextPath = System.getenv().getOrDefault("AUTH_E2E_CONTEXT", "/auth-server");
    if (!contextPath.matches("(/[A-Za-z0-9_-]+)+"))
      throw new IllegalArgumentException("Invalid fixture context");
    String issuer = origin + contextPath;
    Map<String, String> properties =
        Map.ofEntries(
            Map.entry(
                "server.address",
                System.getenv().getOrDefault("AUTH_E2E_BIND_ADDRESS", "127.0.0.1")),
            Map.entry("server.servlet.context-path", contextPath),
            Map.entry(
                "spring.web.resources.static-locations", bundle.toUri() + ",classpath:/static/"),
            Map.entry("browser-fixture.output", output.toString()),
            Map.entry("server.port", "" + port),
            Map.entry(
                "management.server.port",
                System.getenv().getOrDefault("AUTH_E2E_MANAGEMENT_PORT", "0")),
            Map.entry("server.servlet.session.cookie.secure", Boolean.toString(secureCookies)),
            Map.entry("spring.datasource.url", databaseUrl),
            Map.entry(
                "spring.datasource.driver-class-name",
                postgres ? "org.postgresql.Driver" : "org.h2.Driver"),
            Map.entry(
                "spring.datasource.username",
                System.getenv().getOrDefault("AUTH_E2E_DATABASE_USERNAME", "sa")),
            Map.entry(
                "spring.datasource.password",
                System.getenv().getOrDefault("AUTH_E2E_DATABASE_PASSWORD", "fixture-only")),
            Map.entry("spring.datasource.hikari.connection-timeout", postgres ? "3000" : "30000"),
            Map.entry("spring.jpa.hibernate.ddl-auto", postgres ? "validate" : "create-drop"),
            Map.entry("app.shared-state.mode", sharedJdbc ? "jdbc" : "memory"),
            Map.entry(
                "app.pepper",
                System.getenv()
                    .getOrDefault("AUTH_E2E_PEPPER", "browser-e2e-test-only-pepper-32-characters")),
            Map.entry(
                "app.key-encryption-key",
                System.getenv()
                    .getOrDefault(
                        "AUTH_E2E_KEY_ENCRYPTION_KEY",
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")),
            Map.entry(
                "app.key-encryption-key-id",
                System.getenv().getOrDefault("AUTH_E2E_KEY_ENCRYPTION_KEY_ID", "v1")),
            Map.entry(
                "app.previous-key-encryption-keys",
                System.getenv().getOrDefault("AUTH_E2E_PREVIOUS_KEY_ENCRYPTION_KEYS", "")),
            Map.entry("oidc.issuer", issuer),
            Map.entry("oidc.allowed-origins", origin),
            Map.entry("portal-admin.static-location", bundle.toUri().toString()),
            Map.entry("sendmail.smtp.host", "127.0.0.1"),
            Map.entry("sendmail.smtp.port", "1"),
            Map.entry("sendmail.smtp.username", "fixture"),
            Map.entry("sendmail.smtp.password", "fixture"),
            Map.entry("logging.level.root", "WARN"));
    properties = new LinkedHashMap<>(properties);
    if (!sharedJdbc)
      properties.put(
          "spring.autoconfigure.exclude",
          "org.springframework.boot.session.autoconfigure.SessionAutoConfiguration,"
              + "org.springframework.boot.session.jdbc.autoconfigure.JdbcSessionAutoConfiguration");
    if (passkeys) {
      properties.put("server.ssl.enabled", "true");
      properties.put(
          "server.ssl.key-store",
          Path.of(System.getenv("AUTH_E2E_PASSKEY_KEYSTORE")).toUri().toString());
      properties.put("server.ssl.key-store-password", "fixture-only");
      properties.put("server.ssl.key-store-type", "PKCS12");
      properties.put("server.servlet.session.cookie.secure", "true");
      properties.put("identity.passkeys.enabled", "true");
      properties.put("identity.passkeys.rp-id", "localhost");
      properties.put("identity.passkeys.origins", origin);
      properties.put("identity.passkeys.minimum-interval-seconds", "1");
    }
    properties.forEach(System::setProperty);
    var context = new SpringApplicationBuilder(AuthServerApplication.class, TestMail.class).run();
    if (!databaseUrl.equals(context.getEnvironment().getRequiredProperty("spring.datasource.url"))) {
      context.close();
      throw new IllegalStateException("Browser fixture connected to an unexpected database");
    }
    Map<String, Object> fixture = new LinkedHashMap<>();
    fixture.put("issuer", issuer);
    fixture.put("processId", ProcessHandle.current().pid());
    if (!skipSeed) {
      new TransactionTemplate(context.getBean(PlatformTransactionManager.class))
        .executeWithoutResult(
            status -> {
              App app = new App();
              app.setCode("GLOBAL");
              app.setName("Browser fixture");
              context.getBean(AppRepository.class).save(app);
              Role role = new Role();
              role.setApp(app);
              role.setName("user");
              context.getBean(RoleRepository.class).save(role);
              var passwordEncoder = context.getBean(PasswordEncoder.class);
              // These disposable fixture identities share one known password. Reuse its
              // Argon2 hash instead of allocating the memory-hard encoder for every user.
              var fixturePasswordHash = passwordEncoder.encode("BrowserE2e!2026");
              for (String name :
                  List.of(
                      "alice",
                      "bob",
                      "mfa",
                      "temporary",
                      "denied",
                      "race",
                      "passkey-uv",
                      "csrf",
                      "recovery",
                      "recovery-mfa",
                      "factor-backup",
                      "factor-admin-a",
                      "factor-admin-b",
                      "factor-target")) {
                User user = new User();
                user.setUsername(name);
                user.setEmail(name + "@example.test");
                user.setPasswordHash(fixturePasswordHash);
                user.setPasswordChangedAt(
                    name.equals("temporary")
                        ? TemporaryPasswordSupport.changedAtFor(true)
                        : Instant.now());
                if (name.startsWith("recovery") || name.startsWith("factor-")) {
                  user.setVerifiedEmailVersion(user.getEmailVersion());
                  user.setEmailVerifiedAt(Instant.now());
                }
                user.setRequireMfa(
                    name.equals("mfa")
                        || name.equals("recovery-mfa")
                        || name.startsWith("factor-"));
                user.setMfaMethod(user.isRequireMfa() ? "COORDINATE_CARD" : null);
                context.getBean(UserRepository.class).save(user);
                UserRole link = new UserRole();
                link.setId(new UserRoleId(user.getUserId(), role.getId()));
                link.setUser(user);
                link.setRole(role);
                context.getBean(UserRoleRepository.class).save(link);
                if (name.startsWith("factor-admin")) {
                  var adminRole =
                      context
                          .getBean(RoleRepository.class)
                          .findByAppCodeAndName("GLOBAL", "superadmin")
                          .orElseGet(
                              () -> {
                                var a = new Role();
                                a.setApp(app);
                                a.setName("superadmin");
                                return context.getBean(RoleRepository.class).save(a);
                              });
                  var adminLink = new UserRole();
                  adminLink.setId(new UserRoleId(user.getUserId(), adminRole.getId()));
                  adminLink.setUser(user);
                  adminLink.setRole(adminRole);
                  context.getBean(UserRoleRepository.class).save(adminLink);
                }
                Map<String, Object> identity = new LinkedHashMap<>();
                identity.put("userId", user.getUserId());
                if (user.isRequireMfa())
                  identity.put(
                      "cells",
                      context
                          .getBean(AdminCoordinateCardService.class)
                          .generateOrRotate(user.getUserId(), false, "fixture")
                          .cells());
                fixture.put(name, identity);
              }
              Client client = new Client("browser-spa");
              client.setAccessTokenFormat(
                  es.construk.authserver.data.internal.AccessTokenFormat.valueOf(
                      System.getenv().getOrDefault("AUTH_E2E_TOKEN_FORMAT", "OPAQUE")));
              client.setApp(app);
              client.setRequirePkce(true);
              client.setAccessTokenTtl(300);
              for (String path : List.of("e2e-callback.html")) {
                ClientRedirectUri redirect = new ClientRedirectUri();
                redirect.setClient(client);
                redirect.setUri(issuer + "/portal-admin/" + path);
                client.getRedirectUris().add(redirect);
              }
              ClientPostLogoutRedirectUri logout = new ClientPostLogoutRedirectUri();
              logout.setClient(client);
              logout.setUri(issuer + "/portal-admin/logged-out.html");
              client.getPostLogoutRedirectUris().add(logout);
              for (String name : List.of("openid", "profile", "email", "offline_access")) {
                ClientScope scope = new ClientScope();
                scope.setClient(client);
                scope.setScope(name);
                client.getAllowedScopes().add(scope);
              }
              for (String name : List.of("authorization_code", "refresh_token")) {
                ClientGrantType grant = new ClientGrantType();
                grant.setClient(client);
                grant.setGrantType(name);
                client.getAllowedGrantTypes().add(grant);
              }
              context.getBean(ClientRepository.class).save(client);
              Audience audience = new Audience();
              audience.setApp(app);
              audience.setAud("GLOBAL_ADMIN");
              context.getBean(AudienceRepository.class).save(audience);
              ClientAudience binding = new ClientAudience();
              binding.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
              binding.setClient(client);
              binding.setAudience(audience);
              context.getBean(ClientAudienceRepository.class).save(binding);
              // Independent resource-server fixture, with an application audience of its own.
              App resourceApp = new App();
              resourceApp.setCode("CONSUMER");
              resourceApp.setName("Consumer fixture");
              context.getBean(AppRepository.class).save(resourceApp);
              Audience resourceAudience = new Audience();
              resourceAudience.setApp(resourceApp);
              resourceAudience.setAud("CONSUMER_API");
              context.getBean(AudienceRepository.class).save(resourceAudience);
              Role reader = new Role();
              reader.setApp(resourceApp);
              reader.setName("reader");
              context.getBean(RoleRepository.class).save(reader);
              var alice =
                  context.getBean(UserRepository.class).findByUsername("alice").orElseThrow();
              UserRole resourceRole = new UserRole();
              resourceRole.setUser(alice);
              resourceRole.setRole(reader);
              resourceRole.setId(new UserRoleId(alice.getUserId(), reader.getId()));
              context.getBean(UserRoleRepository.class).save(resourceRole);
              for (String id :
                  List.of(
                      "consumer-opaque",
                      "consumer-jwt",
                      "consumer-opaque-short",
                      "consumer-jwt-short",
                      "consumer-introspection")) {
                Client resourceClient = new Client(id);
                resourceClient.setApp(resourceApp);
                resourceClient.setRequirePkce(true);
                resourceClient.setAccessTokenFormat(
                    id.contains("jwt")
                        ? es.construk.authserver.data.internal.AccessTokenFormat.JWT
                        : es.construk.authserver.data.internal.AccessTokenFormat.OPAQUE);
                resourceClient.setAccessTokenTtl(id.endsWith("short") ? 3 : 1200);
                resourceClient.setRefreshTokenTtl(600);
                if (id.equals("consumer-introspection")) {
                  resourceClient.setConfidential(true);
                  resourceClient.setClientSecretHash(
                      passwordEncoder.encode("ConsumerFixture!2026"));
                }
                ClientRedirectUri uri = new ClientRedirectUri();
                uri.setClient(resourceClient);
                uri.setUri(issuer + "/portal-admin/e2e-callback.html");
                resourceClient.getRedirectUris().add(uri);
                for (String name : List.of("openid", "profile", "email", "offline_access")) {
                  ClientScope scope = new ClientScope();
                  scope.setClient(resourceClient);
                  scope.setScope(name);
                  resourceClient.getAllowedScopes().add(scope);
                }
                for (String name : List.of("authorization_code", "refresh_token")) {
                  ClientGrantType grant = new ClientGrantType();
                  grant.setClient(resourceClient);
                  grant.setGrantType(name);
                  resourceClient.getAllowedGrantTypes().add(grant);
                }
                context.getBean(ClientRepository.class).save(resourceClient);
                ClientAudience resourceBinding = new ClientAudience();
                resourceBinding.setClient(resourceClient);
                resourceBinding.setAudience(resourceAudience);
                resourceBinding.setId(
                    new ClientAudienceId(resourceClient.getClientId(), resourceAudience.getId()));
                context.getBean(ClientAudienceRepository.class).save(resourceBinding);
              }
              context
                  .getBean(OperationalLockRepository.class)
                  .save(new OperationalLock("signing_keys"));
              context
                  .getBean(AdminKeyService.class)
                  .create(new KeyCreateRequest("RS256", true, true));
            });
      Files.writeString(
          output.resolve("fixture.json"),
          context.getBean(ObjectMapper.class).writeValueAsString(fixture));
    }
    String brand = System.getenv("AUTH_E2E_BRAND");
    if (brand != null) {
      Files.createDirectories(bundle.resolve("assets"));
      Files.writeString(
          bundle.resolve("assets/branding.json"),
          context
              .getBean(ObjectMapper.class)
              .writeValueAsString(Map.of("name", brand, "logo", "construk.svg")));
    }
    Files.writeString(
        bundle.resolve("index.html"), "<!doctype html><title>E2E</title><h1>Browser fixture</h1>");
    Files.writeString(
        bundle.resolve("logged-out.html"),
        "<!doctype html><title>Logged out</title><h1>Sesión cerrada</h1>");
    // Creating the callback last signals to Playwright that all database fixtures are ready.
    Files.writeString(
        bundle.resolve("e2e-callback.html"),
        "<!doctype html><title>OAuth callback</title><h1>OAuth callback</h1>");
    System.out.println("BROWSER_E2E_READY " + issuer);
  }
}
