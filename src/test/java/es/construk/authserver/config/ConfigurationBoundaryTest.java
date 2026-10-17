package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.util.ClientAuthUtils;
import java.nio.charset.StandardCharsets;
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
  void basicProviderRequiresAConfidentialClientAndReturnsNoSecret() {
    ClientRepository clients = mock(ClientRepository.class);
    PasswordEncoder encoder = mock(PasswordEncoder.class);
    ClientAuthenticationProvider provider = new ClientAuthenticationProvider(clients, encoder);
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
  }

  @Test
  void clientAuthenticationBoundsAndBasicFormAmbiguity() {
    ClientRepository clients = mock(ClientRepository.class);
    PasswordEncoder encoder = mock(PasswordEncoder.class);
    Client client = new Client("c");
    when(clients.findById("c")).thenReturn(Optional.of(client));
    for (String id : Arrays.asList(null, " ", "c".repeat(101)))
      assertThrows(
          OAuthClientAuthException.class,
          () -> ClientAuthUtils.authenticateClient(null, id, null, clients, encoder));
    for (String decoded : List.of("no-colon", ":s", "c%ZZ:s"))
      assertThrows(
          OAuthClientAuthException.class,
          () -> ClientAuthUtils.authenticateClient(basic(decoded), null, null, clients, encoder));
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient(basic("c:s"), "c", null, clients, encoder));
    client.setConfidential(true);
    for (String secret : Arrays.asList(null, " ", "s".repeat(257), "s"))
      assertThrows(
          OAuthClientAuthException.class,
          () -> ClientAuthUtils.authenticateClient(null, "c", secret, clients, encoder));
    client.setClientSecretHash("hash");
    when(encoder.matches("s", "hash")).thenReturn(true);
    assertSame(
        client, ClientAuthUtils.authenticateClient(basic("c:s"), "c", null, clients, encoder));
  }

  static String basic(String value) {
    return "Basic " + Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
  }
}
