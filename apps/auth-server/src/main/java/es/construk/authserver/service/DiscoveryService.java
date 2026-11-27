package es.construk.authserver.service;

import es.construk.authserver.Constants;
import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.data.response.OpenIdConfigurationResponse;
import es.construk.authserver.util.OidcClaimsRequest;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class DiscoveryService {
  private final JwtService jwtService;
  private final PushedAuthorizationProperties pushedAuthorizationProperties;
  private final OidcProperties oidcProperties;
  private final IdTokenSigningAlgorithms idTokenSigningAlgorithms;

  @org.springframework.beans.factory.annotation.Autowired
  public DiscoveryService(
      JwtService jwtService,
      PushedAuthorizationProperties pushedAuthorizationProperties,
      OidcProperties oidcProperties,
      IdTokenSigningAlgorithms idTokenSigningAlgorithms) {
    this.jwtService = jwtService;
    this.pushedAuthorizationProperties = pushedAuthorizationProperties;
    this.oidcProperties = oidcProperties;
    this.idTokenSigningAlgorithms = idTokenSigningAlgorithms;
  }

  public OpenIdConfigurationResponse discovery() {
    String basePath = jwtService.getIssuer();
    List<String> RESPONSE_TYPES_SUPPORTED = List.of("code");
    List<String> GRANT_TYPES_SUPPORTED =
        List.of(
            "authorization_code",
            "refresh_token",
            "client_credentials",
            TokenService.TOKEN_EXCHANGE_GRANT);
    List<String> SCOPES_SUPPORTED =
        List.of(
            "openid",
            "profile",
            "email",
            "phone",
            "attributes",
            "offline_access",
            "mcp.read",
            "mcp.capture");
    List<String> CODE_CHALLENGE_METHODS_SUPPORTED = List.of("S256");
    OpenIdConfigurationResponse openIdConfigurationResponse = new OpenIdConfigurationResponse();
    openIdConfigurationResponse.setIssuer(basePath);
    openIdConfigurationResponse.setBackchannelLogoutSupported(true);
    openIdConfigurationResponse.setBackchannelLogoutSessionSupported(true);
    openIdConfigurationResponse.setClaimsSupported(
        java.util.stream.Stream.concat(
                java.util.stream.Stream.of(
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nonce",
            "auth_time",
            "amr",
            "acr",
            "sid",
                    "at_hash",
                    "locale",
                    "zoneinfo",
                    "phone_number"),
                OidcClaimsRequest.SUPPORTED_CLAIMS.stream())
            .toList());
    openIdConfigurationResponse.setAcrValuesSupported(AcrLevels.SUPPORTED);
    openIdConfigurationResponse.setClaimsParameterSupported(true);
    openIdConfigurationResponse.setClientIdMetadataDocumentSupported(
        !oidcProperties.clientIdMetadataDocumentUrlSet().isEmpty());
    openIdConfigurationResponse.setAuthorizationEndpoint(basePath + Constants.AuthServer.AUTHORIZE);
    openIdConfigurationResponse.setPushedAuthorizationRequestEndpoint(
        basePath + Constants.AuthServer.PUSHED_AUTHORIZATION_REQUEST);
    openIdConfigurationResponse.setRequirePushedAuthorizationRequests(
        pushedAuthorizationProperties.isRequirePushedAuthorizationRequests());
    openIdConfigurationResponse.setTokenEndpoint(basePath + Constants.AuthServer.TOKEN);
    openIdConfigurationResponse.setDeviceAuthorizationEndpoint(basePath + "/device_authorization");
    openIdConfigurationResponse.setUserInfoEndpoint(basePath + Constants.AuthServer.USERINFO);
    openIdConfigurationResponse.setJwksUri(basePath + Constants.AuthServer.JWKS);
    openIdConfigurationResponse.setResponseTypesSupported(RESPONSE_TYPES_SUPPORTED);
    openIdConfigurationResponse.setResponseModesSupported(List.of("query"));
    openIdConfigurationResponse.setGrantTypesSupported(GRANT_TYPES_SUPPORTED);
    openIdConfigurationResponse.setScopesSupported(SCOPES_SUPPORTED);
    openIdConfigurationResponse.setSubjectTypesSupported(
        oidcProperties.supportsPairwiseSubjects() ? List.of("public", "pairwise") : List.of("public"));
    openIdConfigurationResponse.setIdTokenSigningAlgValuesSupported(
        idTokenSigningAlgorithms.available());
    openIdConfigurationResponse.setCodeChallengeMethodsSupported(CODE_CHALLENGE_METHODS_SUPPORTED);
    openIdConfigurationResponse.setEndSessionEndpoint(basePath + Constants.AuthServer.LOGOUT);
    openIdConfigurationResponse.setRevocationEndpoint(basePath + Constants.AuthServer.REVOKE);
    openIdConfigurationResponse.setIntrospectionEndpoint(
        basePath + Constants.AuthServer.INTROSPECT);
    openIdConfigurationResponse.setTokenEndpointAuthMethodsSupported(
        List.of("client_secret_basic", "client_secret_post", "private_key_jwt", "none"));
    openIdConfigurationResponse.setTokenEndpointAuthSigningAlgValuesSupported(
        List.of("RS256", "PS256", "ES256"));
    openIdConfigurationResponse.setDpopSigningAlgValuesSupported(DpopProofService.SIGNING_ALGS);
    return openIdConfigurationResponse;
  }
}
