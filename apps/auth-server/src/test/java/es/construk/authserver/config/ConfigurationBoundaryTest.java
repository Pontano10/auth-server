package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.service.ClientAssertionReplayService;
import es.construk.authserver.service.ClientAuthenticationService;
import es.construk.authserver.service.ClientSecretVerificationGate;
import es.construk.authserver.service.JwtService;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.*;
import org.springframework.security.crypto.password.PasswordEncoder;

class ConfigurationBoundaryTest {
  @Test
  void jwtLifetimeCapIsFiniteAndCannotBeDisabled() {
    var p = new OidcProperties();
    p.setIssuer("https://auth.test");
    assertEquals(300, p.getJwtAccessTokenMaxLifetimeSeconds());
    for (long seconds : new long[] {Long.MIN_VALUE, -1, 0, 59, 3_601, Long.MAX_VALUE}) {
      p.setJwtAccessTokenMaxLifetimeSeconds(seconds);
      assertThrows(IllegalArgumentException.class, p::validate);
    }
    for (long seconds : new long[] {60, 300, 3_600}) {
      p.setJwtAccessTokenMaxLifetimeSeconds(seconds);
      p.validate();
    }
  }

  @Test
  void opSessionLifetimeRequiresAnExplicitFinitePositiveRange() {
    var p = new OidcProperties();
    p.setIssuer("https://auth.test");
    for (long seconds : new long[] {0, 59, 2_592_001, Long.MAX_VALUE}) {
      p.setOpSessionMaxLifetimeSeconds(seconds);
      assertThrows(IllegalArgumentException.class, p::validate);
    }
    for (long seconds : new long[] {60, 43_200, 2_592_000}) {
      p.setOpSessionMaxLifetimeSeconds(seconds);
      p.validate();
    }
  }

  @Test
  void issuerAndCorsOriginsFailClosed() {
    OidcProperties p = new OidcProperties();
    p.setIssuer("https://auth.test/auth-server");
    p.validate();
    p.setIssuer("http://127.0.0.1:8080/auth-server");
    p.setAllowedOrigins(List.of("https://client.test", "http://localhost:8080"));
    p.validate();
    for (String issuer :
        Arrays.asList(
            null,
            "",
            "https://auth.test/",
            "https://auth.test?x=1",
            "app://callback",
            "http://external.test")) {
      p.setIssuer(issuer);
      assertThrows(IllegalArgumentException.class, p::validate);
    }
    p.setIssuer("https://auth.test");
    for (String audience : Arrays.asList(null, " ")) {
      p.setAdminAudience(audience);
      assertThrows(IllegalArgumentException.class, p::validate);
    }
    p.setAdminAudience("GLOBAL_ADMIN");
    for (String origin :
        List.of(
            "https://client.test/path",
            "https://client.test?x=1",
            "http://external.test",
            "javascript:alert(1)")) {
      p.setAllowedOrigins(List.of(origin));
      assertThrows(IllegalArgumentException.class, p::validate);
    }
  }

  @Test
  void clientMetadataDocumentAllowlistRequiresUniqueHttpsPaths() {
    OidcProperties p = new OidcProperties();
    p.setIssuer("https://auth.test");
    p.setClientIdMetadataDocumentUrls(
        "https://openclaw.test/.well-known/mcp-client.json,https://agent.test/oauth/client.json");
    p.validate();
    assertEquals(
        Set.of(
            "https://openclaw.test/.well-known/mcp-client.json",
            "https://agent.test/oauth/client.json"),
        p.clientIdMetadataDocumentUrlSet());

    for (String value :
        List.of(
            "http://openclaw.test/client.json",
            "https://openclaw.test",
            "https://user@openclaw.test/client.json",
            "https://openclaw.test/client.json?secret=value",
            "https://openclaw.test/client.json#fragment",
            "https://openclaw.test/client.json")) {
      p.setClientIdMetadataDocumentUrls(value);
      if ("https://openclaw.test/client.json".equals(value)) {
        p.validate();
      } else {
        assertThrows(IllegalArgumentException.class, p::validate);
      }
    }

    p.setClientIdMetadataDocumentUrls(
        "https://openclaw.test/.well-known/mcp-client.json,https://openclaw.test/.well-known/mcp-client.json");
    assertThrows(IllegalArgumentException.class, p::validate);
  }

  @Test
  void basicProviderRequiresAConfidentialClientAndReturnsNoSecret() {
    ClientRepository clients = mock(ClientRepository.class);
    PasswordEncoder encoder = mock(PasswordEncoder.class);
    ClientAuthenticationService authenticationService =
        new ClientAuthenticationService(
            clients,
            encoder,
            mock(JwtService.class),
            mock(ClientAssertionReplayService.class),
            new es.construk.authserver.service.ClientIdMetadataDocumentPolicy(
                new es.construk.authserver.config.OidcProperties()),
            new ClientSecretVerificationGate(4),
            es.construk.authserver.service.VerifiedClientSecretCache.disabled(),
            mock(es.construk.authserver.web.AuthenticationRateLimitFilter.class));
    ClientAuthenticationProvider provider = new ClientAuthenticationProvider(authenticationService);
    Client client = new Client("c");
    when(clients.findById("c")).thenReturn(Optional.of(client));
    assertThrows(
        BadCredentialsException.class,
        () -> provider.authenticate(new UsernamePasswordAuthenticationToken("missing", "s")));
    assertThrows(
        BadCredentialsException.class,
        () -> provider.authenticate(new UsernamePasswordAuthenticationToken("c", "s")));
    client.setConfidential(true);
    for (String secret : List.of(" ", "s".repeat(257), "s"))
      assertThrows(
          BadCredentialsException.class,
          () -> provider.authenticate(new UsernamePasswordAuthenticationToken("c", secret)));
    client.setClientSecretHash("hash");
    assertThrows(
        BadCredentialsException.class,
        () -> provider.authenticate(new UsernamePasswordAuthenticationToken("c", "wrong")));
    when(encoder.matches("s", "hash")).thenReturn(true);
    var authenticated = provider.authenticate(new UsernamePasswordAuthenticationToken("c", "s"));
    assertNull(authenticated.getCredentials());
    assertTrue(authenticated.isAuthenticated());
    assertEquals("CLIENT:c", authenticated.getAuthorities().iterator().next().getAuthority());
    assertTrue(provider.supports(UsernamePasswordAuthenticationToken.class));
    assertFalse(provider.supports(AnonymousAuthenticationToken.class));
    client.setTokenEndpointAuthMethod("client_secret_post");
    assertThrows(
        BadCredentialsException.class,
        () -> provider.authenticate(new UsernamePasswordAuthenticationToken("c", "s")));
    client.setTokenEndpointAuthMethod("private_key_jwt");
    assertThrows(
        BadCredentialsException.class,
        () -> provider.authenticate(new UsernamePasswordAuthenticationToken("c", "s")));
  }

}
