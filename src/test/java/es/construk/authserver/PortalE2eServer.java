package es.construk.authserver;

import es.construk.AuthServerApplication;
import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.AdminKeyService;
import es.construk.sendmail.EmailClient;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/** Browser-only fixture. Never included in the production JAR; no external database or email. */
public final class PortalE2eServer {
  @TestConfiguration(proxyBeanMethods = false)
  public static class TestMail {
    @Bean
    @Primary
    EmailClient fixtureEmailClient() {
      return org.mockito.Mockito.mock(EmailClient.class);
    }
  }

  /** Fixture-only secret of the portal-admin BFF client (ADR 0018). */
  static final String BFF_SECRET = "portal-e2e-bff-fixture-secret-32-characters";

  /** Confidential Code+PKCE client of the BFF, registered like any other RP. */
  static Client bffClient(
      org.springframework.context.ApplicationContext context, App global, String frontendOrigin) {
    var bffProperties = context.getBean(es.construk.authserver.bff.BffPortalAdminProperties.class);
    Client client = new Client(bffProperties.getClientId());
    client.setApp(global);
    client.setConfidential(true);
    client.setClientSecretHash(context.getBean(PasswordEncoder.class).encode(BFF_SECRET));
    client.setRequirePkce(true);
    client.setAccessTokenFormat(es.construk.authserver.data.internal.AccessTokenFormat.OPAQUE);
    client.setBackchannelLogoutUri(bffProperties.backchannelLogoutUri());
    client.setBackchannelLogoutSessionRequired(true);
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setClient(client);
    redirect.setUri(bffProperties.redirectUri());
    client.getRedirectUris().add(redirect);
    ClientPostLogoutRedirectUri logout = new ClientPostLogoutRedirectUri();
    logout.setClient(client);
    logout.setUri(bffProperties.postLogoutRedirectUri());
    client.getPostLogoutRedirectUris().add(logout);
    for (String name : new String[] {"openid", "profile", "email", "offline_access"}) {
      ClientScope scope = new ClientScope();
      scope.setClient(client);
      scope.setScope(name);
      client.getAllowedScopes().add(scope);
    }
    for (String name : new String[] {"authorization_code", "refresh_token"}) {
      ClientGrantType grant = new ClientGrantType();
      grant.setClient(client);
      grant.setGrantType(name);
      client.getAllowedGrantTypes().add(grant);
    }
    return context.getBean(ClientRepository.class).save(client);
  }

  public static void main(String[] args) {
    int port = Integer.parseInt(args[0]);
    String origin = "http://" + (args.length > 2 ? "localhost" : "127.0.0.1") + ":" + port;
    String frontendOrigin = args.length > 2 ? args[2] : origin;
    if (!frontendOrigin.matches("http://(localhost|127\\.0\\.0\\.1):[0-9]{1,5}"))
      throw new IllegalArgumentException("El frontend de pruebas debe usar loopback");
    Path bundle = Path.of(args[1]).toAbsolutePath().normalize();
    if (!java.nio.file.Files.isRegularFile(bundle.resolve("index.html")))
      throw new IllegalArgumentException("Build del portal inexistente");
    Map<String, String> properties =
        Map.ofEntries(
            Map.entry("server.address", "127.0.0.1"),
            Map.entry("server.port", "" + port),
            Map.entry("management.server.port", "0"),
            Map.entry("server.servlet.session.cookie.secure", "false"),
            Map.entry(
                "spring.datasource.url",
                "jdbc:h2:mem:portal-e2e;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE"),
            Map.entry("spring.datasource.driver-class-name", "org.h2.Driver"),
            Map.entry("spring.datasource.username", "sa"),
            Map.entry("spring.datasource.password", "fixture-only"),
            Map.entry("spring.jpa.hibernate.ddl-auto", "create-drop"),
            Map.entry("app.shared-state.mode", "memory"),
            Map.entry(
                "spring.autoconfigure.exclude",
                "org.springframework.boot.session.autoconfigure.SessionAutoConfiguration,"
                    + "org.springframework.boot.session.jdbc.autoconfigure.JdbcSessionAutoConfiguration"),
            Map.entry("app.pepper", "portal-e2e-test-only-pepper-32-characters"),
            Map.entry("app.key-encryption-key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            Map.entry("oidc.issuer", origin + "/auth-server"),
            Map.entry("oidc.allowed-origins", origin + "," + frontendOrigin),
            Map.entry("bff.portal-admin.issuer", origin + "/auth-server"),
            Map.entry("bff.portal-admin.client-secret", BFF_SECRET),
            Map.entry("bff.portal-admin.origin", frontendOrigin),
            Map.entry("portal-admin.static-location", bundle.toUri().toString() + "/"),
            Map.entry("sendmail.smtp.host", "127.0.0.1"),
            Map.entry("sendmail.smtp.port", "1"),
            Map.entry("sendmail.smtp.username", "fixture"),
            Map.entry("sendmail.smtp.password", "fixture"),
            Map.entry("logging.level.root", "WARN"));
    properties.forEach(System::setProperty);
    var context = new SpringApplicationBuilder(AuthServerApplication.class, TestMail.class).run();
    if (!context
        .getEnvironment()
        .getRequiredProperty("spring.datasource.url")
        .startsWith("jdbc:h2:mem:portal-e2e")) {
      context.close();
      throw new IllegalStateException("Solo se permite la base efímera de pruebas");
    }
    new TransactionTemplate(context.getBean(PlatformTransactionManager.class))
        .executeWithoutResult(
            status -> {
              var apps = context.getBean(AppRepository.class);
              App global = new App();
              global.setCode("GLOBAL");
              global.setName("Identidad global");
              apps.save(global);
              App demo = new App();
              demo.setCode("DEMO");
              demo.setName("Aplicación de pruebas");
              apps.save(demo);
              var roleRepo = context.getBean(RoleRepository.class);
              for (String name : new String[] {"admin", "superadmin"}) {
                Role role = new Role();
                role.setApp(global);
                role.setName(name);
                roleRepo.save(role);
                User user = new User();
                user.setUsername(name + "-e2e");
                user.setEmail(name + "@example.test");
                user.setPasswordHash(
                    context.getBean(PasswordEncoder.class).encode("PortalE2e!2026"));
                user.setPasswordChangedAt(Instant.now());
                context.getBean(UserRepository.class).save(user);
                UserRole link = new UserRole();
                link.setId(new UserRoleId(user.getUserId(), role.getId()));
                link.setUser(user);
                link.setRole(role);
                context.getBean(UserRoleRepository.class).save(link);
                if (name.equals("admin")) {
                  AppAdminUser admin = new AppAdminUser();
                  admin.setApp(demo);
                  admin.setUser(user);
                  AppAdminUserId adminId = new AppAdminUserId();
                  adminId.setAppId(demo.getId());
                  adminId.setUserId(user.getUserId());
                  admin.setId(adminId);
                  context.getBean(AppAdminUserRepository.class).save(admin);
                }
              }
              Role reader = new Role();
              reader.setApp(demo);
              reader.setName("reader");
              roleRepo.save(reader);
              Client client = new Client("portal-admin-spa");
              client.setApp(global);
              client.setRequirePkce(true);
              String format = System.getenv().getOrDefault("PORTAL_TEST_TOKEN_FORMAT", "OPAQUE");
              if (!java.util.Set.of("OPAQUE", "JWT").contains(format))
                throw new IllegalArgumentException("Invalid portal test token format");
              client.setAccessTokenFormat(
                  es.construk.authserver.data.internal.AccessTokenFormat.valueOf(format));
              client.setAccessTokenTtl(3);
              client.setIdTokenTtl(120);
              client.setRefreshTokenTtl(600);
              ClientRedirectUri redirect = new ClientRedirectUri();
              redirect.setClient(client);
              redirect.setUri(frontendOrigin + "/auth-server/portal-admin/auth/callback");
              client.getRedirectUris().add(redirect);
              ClientPostLogoutRedirectUri logout = new ClientPostLogoutRedirectUri();
              logout.setClient(client);
              logout.setUri(frontendOrigin + "/auth-server/portal-admin/login");
              client.getPostLogoutRedirectUris().add(logout);
              for (String name : new String[] {"openid", "profile", "email", "offline_access"}) {
                ClientScope scope = new ClientScope();
                scope.setClient(client);
                scope.setScope(name);
                client.getAllowedScopes().add(scope);
              }
              for (String name : new String[] {"authorization_code", "refresh_token"}) {
                ClientGrantType grant = new ClientGrantType();
                grant.setClient(client);
                grant.setGrantType(name);
                client.getAllowedGrantTypes().add(grant);
              }
              context.getBean(ClientRepository.class).save(client);
              Client bff = bffClient(context, global, frontendOrigin);
              Audience audience = new Audience();
              audience.setApp(global);
              audience.setAud("GLOBAL_ADMIN");
              context.getBean(AudienceRepository.class).save(audience);
              ClientAudience binding = new ClientAudience();
              binding.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
              binding.setClient(client);
              binding.setAudience(audience);
              context.getBean(ClientAudienceRepository.class).save(binding);
              ClientAudience bffBinding = new ClientAudience();
              bffBinding.setId(new ClientAudienceId(bff.getClientId(), audience.getId()));
              bffBinding.setClient(bff);
              bffBinding.setAudience(audience);
              context.getBean(ClientAudienceRepository.class).save(bffBinding);
              context
                  .getBean(OperationalLockRepository.class)
                  .save(new OperationalLock("signing_keys"));
              context
                  .getBean(AdminKeyService.class)
                  .create(new KeyCreateRequest("RS256", true, true));
            });
    System.out.println("PORTAL_E2E_READY " + origin);
  }
}
