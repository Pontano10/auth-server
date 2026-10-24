package es.construk.authserver;

import es.construk.AuthServerApplication;
import es.construk.authserver.data.internal.AccessTokenFormat;
import es.construk.authserver.data.request.KeyCreateRequest;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.entity.client.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.service.AdminKeyService;
import es.construk.sendmail.EmailClient;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** HTTPS pre-staging lab. Test classpath only, ephemeral H2 and no real mail delivery. */
public final class ConformanceLabServer {
  private ConformanceLabServer() {}

  @TestConfiguration(proxyBeanMethods = false)
  public static class TestMail {
    @Bean
    @Primary
    EmailClient conformanceEmail() {
      return org.mockito.Mockito.mock(EmailClient.class);
    }
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 1) throw new IllegalArgumentException("Expected private lab input path");
    Path input = Path.of(args[0]).toAbsolutePath().normalize();
    Path output = input.getParent();
    JsonNode lab = JsonMapper.builder().build().readTree(Files.readString(input));
    String issuer = lab.required("issuer").asString();
    URI uri = URI.create(issuer);
    int port = lab.required("port").asInt();
    if (!"https".equals(uri.getScheme())
        || !"127.0.0.1".equals(uri.getHost())
        || !"/auth-server".equals(uri.getPath())
        || uri.getPort() != port
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null)
      throw new IllegalArgumentException("Lab requires its own loopback HTTPS issuer");
    String database =
        "jdbc:h2:mem:oidc-conformance;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE";
    Map<String, String> properties =
        Map.ofEntries(
            Map.entry("spring.config.location", "classpath:/application.yml"),
            Map.entry("spring.profiles.active", ""),
            Map.entry("server.address", "127.0.0.1"),
            Map.entry("server.port", Integer.toString(port)),
            Map.entry("management.server.port", "0"),
            Map.entry("server.servlet.context-path", "/auth-server"),
            Map.entry("server.servlet.session.cookie.secure", "true"),
            Map.entry("server.ssl.enabled", "true"),
            Map.entry("server.ssl.key-store", output.resolve("server.p12").toUri().toString()),
            Map.entry("server.ssl.key-store-type", "PKCS12"),
            Map.entry(
                "server.ssl.key-store-password", lab.required("keystore_password").asString()),
            Map.entry("spring.datasource.url", database),
            Map.entry("spring.datasource.driver-class-name", "org.h2.Driver"),
            Map.entry("spring.datasource.username", "sa"),
            Map.entry("spring.datasource.password", lab.required("database_password").asString()),
            Map.entry("spring.jpa.hibernate.ddl-auto", "create-drop"),
            Map.entry("app.shared-state.mode", "memory"),
            Map.entry(
                "spring.autoconfigure.exclude",
                "org.springframework.boot.session.autoconfigure.SessionAutoConfiguration,"
                    + "org.springframework.boot.session.jdbc.autoconfigure.JdbcSessionAutoConfiguration"),
            Map.entry("app.pepper", lab.required("pepper").asString()),
            Map.entry("app.key-encryption-key", lab.required("key_encryption_key").asString()),
            Map.entry("oidc.issuer", issuer),
            Map.entry(
                "oidc.allowed-origins",
                "https://127.0.0.1:" + port + "," + lab.required("suite_base_url").asString()),
            Map.entry("oidc.provisioning-clients", ""),
            Map.entry("oidc.access-token-format", lab.required("access_token_format").asString()),
            Map.entry("portal-admin.static-location", output.resolve("static").toUri().toString()),
            Map.entry("sendmail.smtp.host", "127.0.0.1"),
            Map.entry("sendmail.smtp.port", "1"),
            Map.entry("sendmail.smtp.username", "unused"),
            Map.entry("sendmail.smtp.password", "unused"),
            Map.entry("logging.level.root", "WARN"));
    properties.forEach(System::setProperty);
    if (lab.has("interop")) {
      // Only the isolated JVM trusts this ephemeral lab certificate; no machine trust change.
      var trust = java.security.KeyStore.getInstance("PKCS12");
      trust.load(null, null);
      try (var certificate = Files.newInputStream(output.resolve("server.crt"))) {
        trust.setCertificateEntry(
            "rp-lab",
            java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(certificate));
      }
      Path trustFile = output.resolve("op-rp-trust.private.p12");
      try (var stream = Files.newOutputStream(trustFile)) {
        trust.store(stream, lab.required("keystore_password").asString().toCharArray());
      }
      System.setProperty("javax.net.ssl.trustStore", trustFile.toString());
      System.setProperty(
          "javax.net.ssl.trustStorePassword", lab.required("keystore_password").asString());
      System.setProperty("javax.net.ssl.trustStoreType", "PKCS12");
    }
    var context = new SpringApplicationBuilder(AuthServerApplication.class, TestMail.class).run();
    if (lab.has("interop")) {
      context
          .getBean(es.construk.authserver.config.BackchannelProperties.class)
          .setDestinations(Map.of(lab.required("suite_base_url").asString(), List.of("127.0.0.1")));
      context.getBean(es.construk.authserver.config.OutboxProperties.class).setRetrySeconds(1);
    }
    if (!database.equals(context.getEnvironment().getRequiredProperty("spring.datasource.url"))) {
      context.close();
      throw new IllegalStateException("Conformance lab requires its own ephemeral database");
    }
    try {
      new TransactionTemplate(context.getBean(PlatformTransactionManager.class))
          .executeWithoutResult(
              status -> {
                var apps = context.getBean(AppRepository.class);
                var clients = context.getBean(ClientRepository.class);
                var passwords = context.getBean(PasswordEncoder.class);
                App app = new App();
                app.setCode("OIDC_LAB");
                app.setName("Isolated conformance lab");
                apps.save(app);
                Audience audience = new Audience();
                audience.setApp(app);
                audience.setAud("urn:construk:oidc-lab");
                context.getBean(AudienceRepository.class).save(audience);
                User user = new User();
                user.setUsername(lab.required("username").asString());
                user.setEmail("conformance@example.test");
                user.setPasswordHash(passwords.encode(lab.required("password").asString()));
                user.setPasswordChangedAt(Instant.now());
                context.getBean(UserRepository.class).save(user);
                if (lab.has("interop")) {
                  Role role = new Role();
                  role.setApp(app);
                  role.setName("reader");
                  context.getBean(RoleRepository.class).save(role);
                  UserRole membership = new UserRole();
                  membership.setId(new UserRoleId(user.getUserId(), role.getId()));
                  membership.setUser(user);
                  membership.setRole(role);
                  context.getBean(UserRoleRepository.class).save(membership);
                  User outsider = new User();
                  outsider.setUsername(lab.get("interop").required("outsider_username").asString());
                  outsider.setPasswordHash(
                      passwords.encode(
                          lab.get("interop").required("outsider_password").asString()));
                  outsider.setPasswordChangedAt(Instant.now());
                  context.getBean(UserRepository.class).save(outsider);
                }
                for (JsonNode definition : lab.required("clients")) {
                  Client client = new Client(definition.required("client_id").asString());
                  client.setApp(app);
                  String authenticationMethod = definition.required("method").asString();
                  client.setTokenEndpointAuthMethod(authenticationMethod);
                  client.setConfidential(!"none".equals(authenticationMethod));
                  client.setRequirePkce(definition.required("require_pkce").asBoolean());
                  client
                      .getAllowedClaims()
                      .addAll(List.of("email", "email_verified", "name", "preferred_username"));
                  if ("client_secret_basic".equals(authenticationMethod)
                      || "client_secret_post".equals(authenticationMethod))
                    client.setClientSecretHash(
                        passwords.encode(definition.required("client_secret").asString()));
                  if ("private_key_jwt".equals(authenticationMethod)) {
                    if (definition.has("token_endpoint_auth_signing_alg"))
                      client.setTokenEndpointAuthSigningAlg(
                          definition.get("token_endpoint_auth_signing_alg").asText());
                    client.setClientJwks(definition.required("client_jwks").asText());
                  }
                  client.setAccessTokenFormat(
                      AccessTokenFormat.valueOf(lab.required("access_token_format").asString()));
                  client.setAccessTokenTtl(120);
                  client.setIdTokenTtl(120);
                  client.setRefreshTokenTtl(600);
                  ClientRedirectUri redirect = new ClientRedirectUri();
                  redirect.setClient(client);
                  redirect.setUri(lab.required("callback").asString());
                  client.getRedirectUris().add(redirect);
                  if (lab.has("interop")) {
                    client.setBackchannelLogoutUri(
                        lab.required("suite_base_url").asString()
                            + "/backchannel-logout/"
                            + definition.required("client_id").asString());
                    client.setBackchannelLogoutSessionRequired(true);
                    ClientPostLogoutRedirectUri logout = new ClientPostLogoutRedirectUri();
                    logout.setClient(client);
                    logout.setUri(
                        lab.get("interop").required("post_logout_redirect_uri").asString());
                    client.getPostLogoutRedirectUris().add(logout);
                  }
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
                  clients.save(client);
                  ClientAudience binding = new ClientAudience();
                  binding.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
                  binding.setClient(client);
                  binding.setAudience(audience);
                  context.getBean(ClientAudienceRepository.class).save(binding);
                }
                context
                    .getBean(OperationalLockRepository.class)
                    .save(new OperationalLock("signing_keys"));
                context
                    .getBean(AdminKeyService.class)
                    .create(new KeyCreateRequest("RS256", true, true));
              });
      Files.writeString(output.resolve("ready"), issuer);
      System.out.println("OIDC_CONFORMANCE_LAB_READY " + issuer);
      if (lab.has("interop")) {
        var mapper = JsonMapper.builder().build();
        Files.writeString(
            output.resolve("op-process.json"),
            mapper.writeValueAsString(Map.of("processId", ProcessHandle.current().pid())));
        // Test-parent stdin only. No HTTP control endpoint or production bean is added.
        try (var inputCommands =
            new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
          String line;
          while ((line = inputCommands.readLine()) != null) {
            var command = mapper.readTree(line);
            String operation = command.required("operation").asString();
            String kid;
            if ("rotate".equals(operation))
              kid =
                  context
                      .getBean(AdminKeyService.class)
                      .create(new KeyCreateRequest("RS256", true, true))
                      .getKid();
            else if ("retire".equals(operation)) {
              kid = command.required("kid").asString();
              context.getBean(AdminKeyService.class).setPublished(kid, false);
            } else if ("token_lifetime".equals(operation)) {
              int seconds = command.required("seconds").asInt();
              if (seconds != 30 && seconds != 120)
                throw new IllegalArgumentException("Unsupported conformance token lifetime");
              new TransactionTemplate(context.getBean(PlatformTransactionManager.class))
                  .executeWithoutResult(
                      status -> {
                        var clients = context.getBean(ClientRepository.class);
                        var configured = clients.findAll();
                        for (Client client : configured) {
                          client.setAccessTokenTtl(seconds);
                          client.setIdTokenTtl(seconds);
                        }
                        clients.saveAll(configured);
                      });
              kid = "token-lifetime-" + seconds;
            } else throw new IllegalArgumentException("Unknown test-parent operation");
            System.out.println(
                "OP_CONTROL "
                    + mapper.writeValueAsString(
                        Map.of("id", command.required("id").asInt(), "kid", kid)));
          }
        } finally {
          context.close();
        }
      }
    } catch (Exception ex) {
      context.close();
      throw ex;
    }
  }
}
