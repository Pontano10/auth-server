package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import java.util.List;
import org.junit.jupiter.api.Test;

class DiscoverySubjectTypesTest {
  @Test
  void discoveryOnlyAdvertisesPairwiseWhenTheIssuerCanCreateIt() {
    var jwt = mock(JwtService.class);
    when(jwt.getIssuer()).thenReturn("https://issuer.example/auth");
    var par = new PushedAuthorizationProperties();
    var oidc = new OidcProperties();
    var discovery = new DiscoveryService(jwt, par, oidc);

    assertEquals(List.of("public"), discovery.discovery().getSubjectTypesSupported());
    oidc.setPairwiseSubjectSecret("S".repeat(32));
    assertEquals(List.of("public", "pairwise"), discovery.discovery().getSubjectTypesSupported());
  }
}
