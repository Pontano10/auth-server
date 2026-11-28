package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientPostLogoutRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.ClientRepository;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;

/**
 * Reglas de la API de cuenta y de las acciones con vuelta (P2.27) sin levantar el servidor: qué
 * token sirve, a qué dirección se puede volver y qué no es una redirección abierta.
 */
class AccountAccessUnitTest {
  private final ClientRepository clients = mock(ClientRepository.class);
  private final PairwiseSubjectService pairwise = mock(PairwiseSubjectService.class);
  private final OidcProperties oidc = new OidcProperties();
  private AccountAccessService access;
  private AccountActionService actions;
  private Client client;

  @BeforeEach
  void setUp() {
    oidc.setIssuer("https://auth.example.test");
    access = new AccountAccessService(clients, oidc, pairwise);
    actions = new AccountActionService(clients, oidc);
    App app = new App();
    app.setCode("SHOP");
    app.setBrandingTitle("Tienda");
    client = new Client();
    client.setClientId("shop-web");
    client.setApp(app);
    client.getAllowedScopes().add(scope("openid"));
    client.getAllowedScopes().add(scope(AccountAccessService.SCOPE));
    ClientRedirectUri redirect = new ClientRedirectUri();
    redirect.setUri("https://shop.example.test/callback");
    client.getRedirectUris().add(redirect);
    ClientPostLogoutRedirectUri logout = new ClientPostLogoutRedirectUri();
    logout.setUri("http://localhost:4200/bye");
    client.getPostLogoutRedirectUris().add(logout);
    when(clients.findById("shop-web")).thenReturn(Optional.of(client));
    when(clients.findById("other")).thenReturn(Optional.empty());
    when(pairwise.internalUserId("shop-web", "pairwise-sub")).thenReturn("user-1");
  }

  private static ClientScope scope(String value) {
    ClientScope s = new ClientScope();
    s.setScope(value);
    return s;
  }

  private static BearerTokenAuthentication token(Map<String, Object> attrs, String... scopes) {
    List<GrantedAuthority> authorities =
        java.util.Arrays.stream(scopes).<GrantedAuthority>map(SimpleGrantedAuthority::new).toList();
    var principal = new DefaultOAuth2AuthenticatedPrincipal(attrs, authorities);
    var accessToken =
        new OAuth2AccessToken(
            OAuth2AccessToken.TokenType.BEARER, "t", Instant.now(), Instant.now().plusSeconds(60));
    return new BearerTokenAuthentication(principal, accessToken, authorities);
  }

  private static Map<String, Object> attrs(String clientId, String sub, Object aud) {
    Map<String, Object> m = new HashMap<>();
    if (clientId != null) m.put("client_id", clientId);
    if (sub != null) m.put("sub", sub);
    if (aud != null) m.put("aud", aud);
    m.put("active", true);
    return m;
  }

  @Test
  void aPersonTokenForItsOwnAppResolvesToTheInternalUser() {
    var auth = token(attrs("shop-web", "pairwise-sub", "auth-server-account:SHOP"), "SCOPE_account");
    assertEquals("user-1", access.userId(auth));
    assertTrue(access.can(auth));
    assertEquals("SHOP", access.appCode(auth));
  }

  @Test
  void everyOtherTokenShapeIsRefused() {
    String aud = "auth-server-account:SHOP";
    assertNull(access.userId(null));
    assertNull(access.userId(new UsernamePasswordAuthenticationToken("u", "p")));
    assertNull(access.userId(token(attrs("shop-web", "pairwise-sub", aud), "SCOPE_openid")));
    assertNull(access.userId(token(attrs(null, "pairwise-sub", aud), "SCOPE_account")));
    assertNull(access.userId(token(attrs("shop-web", null, aud), "SCOPE_account")));
    assertNull(
        access.userId(token(attrs("shop-web", "shop-web", aud), "SCOPE_account")),
        "client_credentials token: the subject is the client itself");
    assertNull(
        access.userId(token(attrs("shop-web", "pairwise-sub", List.of(aud)), "SCOPE_account")),
        "only a single audience is accepted");
    assertNull(
        access.userId(
            token(attrs("shop-web", "pairwise-sub", "auth-server-machine:SHOP"), "SCOPE_account")),
        "a machine audience never opens the account API");
    assertNull(
        access.userId(
            token(attrs("shop-web", "pairwise-sub", "auth-server-account:OTHER"), "SCOPE_account")),
        "a token for another app is refused");
    assertNull(
        access.userId(token(attrs("other", "pairwise-sub", aud), "SCOPE_account")),
        "an unknown client is refused");
    assertFalse(access.can(token(attrs("shop-web", "pairwise-sub", aud))));
  }

  @Test
  void clientsOutsideAnAppDoNotBelongToIt() {
    assertFalse(access.belongsToApp(null, "SHOP"));
    assertFalse(access.belongsToApp("other", "SHOP"));
    client.setApp(null);
    assertFalse(access.belongsToApp("shop-web", "SHOP"));
  }

  @Test
  void actionsGoToTheRightProfileTabWithAnEncodedReturn() {
    String url =
        actions.portalUrl("MFA", "shop-web", "https://shop.example.test/ajustes?x=1").orElseThrow();
    assertTrue(url.startsWith("https://auth.example.test/portal-admin/app/self?tab=security"), url);
    assertTrue(url.contains("client_id=shop-web"), url);
    assertTrue(url.contains("return_to=https%3A%2F%2Fshop.example.test%2Fajustes%3Fx%3D1"), url);
    assertTrue(
        actions.portalUrl("passkeys", "shop-web", "http://localhost:4200/perfil").isPresent(),
        "the post-logout origin is registered too");
    assertTrue(actions.portalUrl("unknown", "shop-web", "https://shop.example.test/").isEmpty());
    assertTrue(actions.portalUrl(null, "shop-web", "https://shop.example.test/").isEmpty());
  }

  @Test
  void theReturnTargetCarriesTheAppBranding() {
    var target = actions.returnTarget("shop-web", "https://SHOP.example.test/x").orElseThrow();
    assertEquals("shop-web", target.clientId());
    assertEquals("Tienda", target.branding().get("title"));
  }

  @Test
  void noOpenRedirect() {
    assertTrue(actions.returnTarget(null, "https://shop.example.test/").isEmpty());
    assertTrue(actions.returnTarget("x".repeat(256), "https://shop.example.test/").isEmpty());
    assertTrue(actions.returnTarget("shop-web", null).isEmpty());
    assertTrue(actions.returnTarget("other", "https://shop.example.test/").isEmpty());
    assertTrue(
        actions.returnTarget("shop-web", "https://evil.example.test/").isEmpty(),
        "an origin that is not registered");
    assertTrue(
        actions.returnTarget("shop-web", "https://shop.example.test:8443/").isEmpty(),
        "another port is another origin");
    assertTrue(actions.returnTarget("shop-web", "javascript:alert(1)").isEmpty());
    assertTrue(actions.returnTarget("shop-web", "ftp://shop.example.test/").isEmpty());
    assertTrue(actions.returnTarget("shop-web", "not a url").isEmpty());
  }

  @Test
  void onlyAccountClientsOfARealAppMayAskForActions() {
    client.getAllowedScopes().removeIf(s -> AccountAccessService.SCOPE.equals(s.getScope()));
    assertTrue(actions.returnTarget("shop-web", "https://shop.example.test/").isEmpty());
    client.getAllowedScopes().add(scope(AccountAccessService.SCOPE));
    client.getApp().setCode("GLOBAL");
    assertTrue(actions.returnTarget("shop-web", "https://shop.example.test/").isEmpty());
    client.setApp(null);
    assertTrue(actions.returnTarget("shop-web", "https://shop.example.test/").isEmpty());
  }

  @Test
  void webOriginNormalisesSchemeHostAndPort() {
    assertEquals("https://shop.example.test", AccountActionService.webOrigin("HTTPS://Shop.Example.test/a"));
    assertEquals("http://localhost:4200", AccountActionService.webOrigin("http://localhost:4200/x"));
    assertNull(AccountActionService.webOrigin("https://user:pw@shop.example.test/"));
    assertNull(AccountActionService.webOrigin("https://shop.example.test/#frag"));
  }
}
