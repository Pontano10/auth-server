package es.construk.authserver.service;

import es.construk.authserver.Constants;
import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.data.response.OpenIdConfigurationResponse;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class DiscoveryService {
  private final JwtService jwtService;
  private final PushedAuthorizationProperties pushedAuthorizationProperties;
  private final OidcProperties oidcProperties;

  @org.springframework.beans.factory.annotation.Autowired
  public DiscoveryService(
      JwtService jwtService,
      PushedAuthorizationProperties pushedAuthorizationProperties,
      OidcProperties oidcProperties) {
    this.jwtService = jwtService;
    this.pushedAuthorizationProperties = pushedAuthorizationProperties;
    this.oidcProperties = oidcProperties;
  }

  /** Compatibility constructor for tests that exercise discovery with pairwise disabled. */
  public DiscoveryService(
      JwtService jwtService, PushedAuthorizationProperties pushedAuthorizationProperties) {
    this(jwtService, pushedAuthorizationProperties, new OidcProperties());
  }

  public OpenIdConfigurationResponse discovery() {
    String basePath = jwtService.getIssuer();
    List<String> RESPONSE_TYPES_SUPPORTED = List.of("code");
    List<String> GRANT_TYPES_SUPPORTED =
        List.of("authorization_code", "refresh_token", "client_credentials");
    List<String> SCOPES_SUPPORTED = List.of("openid", "profile", "email", "offline_access");
    List<String> ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED =
        List.of("RS256", "RS384", "RS512", "ES256", "ES384", "ES512");
    List<String> CODE_CHALLENGE_METHODS_SUPPORTED = List.of("S256");
    OpenIdConfigurationResponse openIdConfigurationResponse = new OpenIdConfigurationResponse();
    openIdConfigurationResponse.setIssuer(basePath);
    openIdConfigurationResponse.setBackchannelLogoutSupported(true);
    openIdConfigurationResponse.setBackchannelLogoutSessionSupported(true);
    openIdConfigurationResponse.setClaimsSupported(
        List.of(
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nonce",
            "auth_time",
            "amr",
            "sid",
            "at_hash",
            "name",
            "preferred_username",
            "email",
            "email_verified"));
    openIdConfigurationResponse.setAuthorizationEndpoint(basePath + Constants.AuthServer.AUTHORIZE);
    openIdConfigurationResponse.setPushedAuthorizationRequestEndpoint(
        basePath + Constants.AuthServer.PUSHED_AUTHORIZATION_REQUEST);
    openIdConfigurationResponse.setRequirePushedAuthorizationRequests(
        pushedAuthorizationProperties.isRequirePushedAuthorizationRequests());
    openIdConfigurationResponse.setTokenEndpoint(basePath + Constants.AuthServer.TOKEN);
    openIdConfigurationResponse.setUserInfoEndpoint(basePath + Constants.AuthServer.USERINFO);
    openIdConfigurationResponse.setJwksUri(basePath + Constants.AuthServer.JWKS);
    openIdConfigurationResponse.setResponseTypesSupported(RESPONSE_TYPES_SUPPORTED);
    openIdConfigurationResponse.setResponseModesSupported(List.of("query"));
    openIdConfigurationResponse.setGrantTypesSupported(GRANT_TYPES_SUPPORTED);
    openIdConfigurationResponse.setScopesSupported(SCOPES_SUPPORTED);
    openIdConfigurationResponse.setSubjectTypesSupported(
        oidcProperties.supportsPairwiseSubjects() ? List.of("public", "pairwise") : List.of("public"));
    openIdConfigurationResponse.setIdTokenSigningAlgValuesSupported(
        ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED);
    openIdConfigurationResponse.setCodeChallengeMethodsSupported(CODE_CHALLENGE_METHODS_SUPPORTED);
    openIdConfigurationResponse.setEndSessionEndpoint(basePath + Constants.AuthServer.LOGOUT);
    openIdConfigurationResponse.setRevocationEndpoint(basePath + Constants.AuthServer.REVOKE);
    openIdConfigurationResponse.setIntrospectionEndpoint(
        basePath + Constants.AuthServer.INTROSPECT);
    openIdConfigurationResponse.setTokenEndpointAuthMethodsSupported(
        List.of("client_secret_basic", "client_secret_post", "private_key_jwt", "none"));
    openIdConfigurationResponse.setTokenEndpointAuthSigningAlgValuesSupported(
        List.of("RS256", "PS256", "ES256"));
    return openIdConfigurationResponse;
  }
}
