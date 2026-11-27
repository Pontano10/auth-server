package es.construk.authserver.data.response;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.io.Serializable;
import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@NoArgsConstructor
@AllArgsConstructor
@Getter
@Setter
public class OpenIdConfigurationResponse implements Serializable {
  @JsonProperty("backchannel_logout_supported")
  private boolean backchannelLogoutSupported;

  @JsonProperty("backchannel_logout_session_supported")
  private boolean backchannelLogoutSessionSupported;
  @JsonProperty("request_uri_parameter_supported")
  private boolean requestUriParameterSupported;

  @JsonProperty("request_parameter_supported")
  private boolean requestParameterSupported;

  @JsonProperty("claims_parameter_supported")
  private boolean claimsParameterSupported;

  @JsonProperty("client_id_metadata_document_supported")
  private boolean clientIdMetadataDocumentSupported;

  @JsonProperty("claims_supported")
  private List<String> claimsSupported;

  @JsonProperty("acr_values_supported")
  private List<String> acrValuesSupported;

  private String issuer;

  @JsonProperty("authorization_endpoint")
  private String authorizationEndpoint;

  @JsonProperty("token_endpoint")
  private String tokenEndpoint;

  @JsonProperty("pushed_authorization_request_endpoint")
  private String pushedAuthorizationRequestEndpoint;

  @JsonProperty("require_pushed_authorization_requests")
  private boolean requirePushedAuthorizationRequests;

  @JsonProperty("userinfo_endpoint")
  private String userInfoEndpoint;

  @JsonProperty("jwks_uri")
  private String jwksUri;

  @JsonProperty("response_types_supported")
  private List<String> responseTypesSupported;

  @JsonProperty("response_modes_supported")
  private List<String> responseModesSupported;

  @JsonProperty("device_authorization_endpoint")
  private String deviceAuthorizationEndpoint;

  @JsonProperty("grant_types_supported")
  private List<String> grantTypesSupported;

  @JsonProperty("scopes_supported")
  private List<String> scopesSupported;

  @JsonProperty("subject_types_supported")
  private List<String> subjectTypesSupported;

  @JsonProperty("id_token_signing_alg_values_supported")
  private List<String> idTokenSigningAlgValuesSupported;

  @JsonProperty("code_challenge_methods_supported")
  private List<String> codeChallengeMethodsSupported;

  @JsonProperty("end_session_endpoint")
  private String endSessionEndpoint;

  @JsonProperty("revocation_endpoint")
  private String revocationEndpoint;

  @JsonProperty("introspection_endpoint")
  private String introspectionEndpoint;

  @JsonProperty("token_endpoint_auth_methods_supported")
  private List<String> tokenEndpointAuthMethodsSupported;

  @JsonProperty("token_endpoint_auth_signing_alg_values_supported")
  private List<String> tokenEndpointAuthSigningAlgValuesSupported;

  /** RFC 9449 §5.1: algorithms accepted in DPoP proofs. */
  @JsonProperty("dpop_signing_alg_values_supported")
  private List<String> dpopSigningAlgValuesSupported;
}
