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
    var algorithms = mock(IdTokenSigningAlgorithms.class);
    when(algorithms.available()).thenReturn(List.of("RS256"));
    var discovery = new DiscoveryService(jwt, par, oidc, algorithms);

    assertEquals(List.of("public"), discovery.discovery().getSubjectTypesSupported());
    assertEquals(List.of("RS256"), discovery.discovery().getIdTokenSigningAlgValuesSupported());
    assertTrue(discovery.discovery().isClaimsParameterSupported());
    assertFalse(discovery.discovery().isClientIdMetadataDocumentSupported());
    assertTrue(discovery.discovery().getScopesSupported().contains("mcp.read"));
    assertTrue(discovery.discovery().getScopesSupported().contains("mcp.capture"));
    oidc.setClientIdMetadataDocumentUrls("https://openclaw.example/oauth/mcp-client.json");
    assertTrue(discovery.discovery().isClientIdMetadataDocumentSupported());
    oidc.setPairwiseSubjectSecret("S".repeat(32));
    assertEquals(List.of("public", "pairwise"), discovery.discovery().getSubjectTypesSupported());
  }
}
