package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;

/** Every way a machine token is refused (P2.15): only its own app, audience, scope and client. */
class MachineAccessServiceTest {
  private final ClientRepository clients = mock(ClientRepository.class);
  private final OidcProperties oidc = mock(OidcProperties.class);
  private final MachineAccessService access = new MachineAccessService(clients, oidc);

  MachineAccessServiceTest() {
    when(oidc.getMachineAudience()).thenReturn("auth-server-machine");
  }

  private static BearerTokenAuthentication bearer(Map<String, Object> attributes, String... scopes) {
    List<GrantedAuthority> authorities =
        java.util.Arrays.stream(scopes)
            .map(s -> (GrantedAuthority) new SimpleGrantedAuthority("SCOPE_" + s))
            .toList();
    var principal =
        new DefaultOAuth2AuthenticatedPrincipal(
            (String) attributes.getOrDefault("sub", "m2m"), attributes, authorities);
    var token =
        new OAuth2AccessToken(
            OAuth2AccessToken.TokenType.BEARER, "t", Instant.now(), Instant.now().plusSeconds(60));
    return new BearerTokenAuthentication(principal, token, authorities);
  }

  private static Map<String, Object> claims(String clientId, String aud) {
    var map = new HashMap<String, Object>();
    map.put("sub", "m2m");
    if (clientId != null) map.put("client_id", clientId);
    map.put("aud", aud);
    return map;
  }

  private void ownedBy(String appCode) {
    var app = new App();
    app.setCode(appCode);
    var client = new Client("m2m");
    client.setApp(app);
    when(clients.findById("m2m")).thenReturn(Optional.of(client));
  }

  @Test
  void aMatchingMachineTokenOfTheOwnAppIsAccepted() {
    ownedBy("APP");
    assertTrue(access.can(bearer(claims("m2m", "auth-server-machine:APP"), "users.read"), "APP", "users.read"));
  }

  @Test
  void everythingElseIsRefused() {
    ownedBy("APP");
    var good = claims("m2m", "auth-server-machine:APP");
    assertFalse(access.can(new UsernamePasswordAuthenticationToken("m2m", "x", List.of()), "APP", "users.read"));
    assertFalse(access.can(bearer(good, "users.read"), null, "users.read"));
    assertFalse(access.can(bearer(good, "users.read"), "GLOBAL", "users.read"));
    assertFalse(access.can(bearer(claims(null, "auth-server-machine:APP"), "users.read"), "APP", "users.read"));
    assertFalse(access.can(bearer(claims("other", "auth-server-machine:APP"), "users.read"), "APP", "users.read"));
    assertFalse(access.can(bearer(claims("m2m", "auth-server-machine:OTHER"), "users.read"), "APP", "users.read"));
    assertFalse(access.can(bearer(good, "users.block"), "APP", "users.read"), "one scope per operation");
    ownedBy("OTHER");
    assertFalse(access.can(bearer(good, "users.read"), "APP", "users.read"), "client of another app");
    when(clients.findById("m2m")).thenReturn(Optional.empty());
    assertFalse(access.can(bearer(good, "users.read"), "APP", "users.read"));
  }
}
