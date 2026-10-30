package es.construk.authserver.data.request;

import es.construk.authserver.data.RecordCopies;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.util.List;

public record ClientUpdateRequest(
    @Size(max = 256) String secret,
    Boolean requirePkce,
    Boolean confidential,
    @Positive Long accessTokenTtl,
    @Positive Long idTokenTtl,
    @Positive Long refreshTokenTtl,
    Boolean requireMfa,
    @Size(max = 20) String mfaMethod,
    List<@Size(max = 512) String> redirectUris,
    List<@Size(max = 512) String> postLogoutRedirectUris,
    List<@Size(max = 100) String> scopes,
    List<@Size(max = 50) String> grantTypes,
    String accessTokenFormat,
    @com.fasterxml.jackson.annotation.JsonAlias("backchannel_logout_uri") @Size(max = 512)
        String backchannelLogoutUri,
    @com.fasterxml.jackson.annotation.JsonAlias("backchannel_logout_session_required")
        Boolean backchannelLogoutSessionRequired,
    @Size(max = 32) String tokenEndpointAuthMethod,
    @Size(max = 16) String tokenEndpointAuthSigningAlg,
    @Size(max = es.construk.authserver.service.ClientJwksValidator.MAX_JWKS_LENGTH)
        String clientJwks,
    @com.fasterxml.jackson.annotation.JsonAlias("subject_type") @Size(max = 16)
        String subjectType,
    @com.fasterxml.jackson.annotation.JsonAlias("sector_identifier_uri") @Size(max = 512)
        String sectorIdentifierUri,
    @com.fasterxml.jackson.annotation.JsonProperty("id_token_signed_response_alg")
        @com.fasterxml.jackson.annotation.JsonAlias("idTokenSignedResponseAlg")
        @Size(max = 16) String idTokenSignedResponseAlg,
    @Size(max = 4) List<@Size(max = 64) String> allowedClaims) {
  public ClientUpdateRequest {
    redirectUris = RecordCopies.immutableList(redirectUris);
    postLogoutRedirectUris = RecordCopies.immutableList(postLogoutRedirectUris);
    scopes = RecordCopies.immutableList(scopes);
    grantTypes = RecordCopies.immutableList(grantTypes);
    allowedClaims = RecordCopies.immutableList(allowedClaims);
  }

  /** Source compatibility for callers that supplied the previous complete client contract. */
  public ClientUpdateRequest(
      String secret,
      Boolean requirePkce,
      Boolean confidential,
      Long accessTokenTtl,
      Long idTokenTtl,
      Long refreshTokenTtl,
      Boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes,
      String accessTokenFormat,
      String backchannelLogoutUri,
      Boolean backchannelLogoutSessionRequired,
      String tokenEndpointAuthMethod,
      String tokenEndpointAuthSigningAlg,
      String clientJwks,
      String subjectType,
      String sectorIdentifierUri) {
    this(
        secret,
        requirePkce,
        confidential,
        accessTokenTtl,
        idTokenTtl,
        refreshTokenTtl,
        requireMfa,
        mfaMethod,
        redirectUris,
        postLogoutRedirectUris,
        scopes,
        grantTypes,
        accessTokenFormat,
        backchannelLogoutUri,
        backchannelLogoutSessionRequired,
        tokenEndpointAuthMethod,
        tokenEndpointAuthSigningAlg,
        clientJwks,
        subjectType,
        sectorIdentifierUri,
        null,
        null);
  }

  public ClientUpdateRequest(
      String secret,
      Boolean requirePkce,
      Boolean confidential,
      Long accessTokenTtl,
      Long idTokenTtl,
      Long refreshTokenTtl,
      Boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes,
      String accessTokenFormat,
      String backchannelLogoutUri,
      Boolean backchannelLogoutSessionRequired,
      String tokenEndpointAuthMethod,
      String tokenEndpointAuthSigningAlg,
      String clientJwks) {
    this(
        secret,
        requirePkce,
        confidential,
        accessTokenTtl,
        idTokenTtl,
        refreshTokenTtl,
        requireMfa,
        mfaMethod,
        redirectUris,
        postLogoutRedirectUris,
        scopes,
        grantTypes,
        accessTokenFormat,
        backchannelLogoutUri,
        backchannelLogoutSessionRequired,
        tokenEndpointAuthMethod,
        tokenEndpointAuthSigningAlg,
        clientJwks,
        null,
        null,
        null,
        null);
  }

  public ClientUpdateRequest(
      String secret,
      Boolean requirePkce,
      Boolean confidential,
      Long accessTokenTtl,
      Long idTokenTtl,
      Long refreshTokenTtl,
      Boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes,
      String accessTokenFormat) {
    this(
        secret,
        requirePkce,
        confidential,
        accessTokenTtl,
        idTokenTtl,
        refreshTokenTtl,
        requireMfa,
        mfaMethod,
        redirectUris,
        postLogoutRedirectUris,
        scopes,
        grantTypes,
        accessTokenFormat,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null);
  }

  public ClientUpdateRequest(
      String secret,
      Boolean requirePkce,
      Boolean confidential,
      Long accessTokenTtl,
      Long idTokenTtl,
      Long refreshTokenTtl,
      Boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes) {
    this(
        secret,
        requirePkce,
        confidential,
        accessTokenTtl,
        idTokenTtl,
        refreshTokenTtl,
        requireMfa,
        mfaMethod,
        redirectUris,
        postLogoutRedirectUris,
        scopes,
        grantTypes,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null);
  }
}
