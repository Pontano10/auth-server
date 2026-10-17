package es.construk.authserver.data.response;

import java.util.List;

public record ClientResponse(
    String clientId,
    String appCode,
    boolean confidential,
    boolean requirePkce,
    long accessTokenTtl,
    long idTokenTtl,
    long refreshTokenTtl,
    boolean requireMfa,
    String mfaMethod,
    List<String> redirectUris,
    List<String> postLogoutRedirectUris,
    List<String> scopes,
    List<String> grantTypes,
    String accessTokenFormat,
    String backchannelLogoutUri,
    boolean backchannelLogoutSessionRequired) {
  public ClientResponse(
      String clientId,
      String appCode,
      boolean confidential,
      boolean requirePkce,
      long accessTokenTtl,
      long idTokenTtl,
      long refreshTokenTtl,
      boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes,
      String accessTokenFormat) {
    this(
        clientId,
        appCode,
        confidential,
        requirePkce,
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
        false);
  }

  public ClientResponse(
      String clientId,
      String appCode,
      boolean confidential,
      boolean requirePkce,
      long accessTokenTtl,
      long idTokenTtl,
      long refreshTokenTtl,
      boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes) {
    this(
        clientId,
        appCode,
        confidential,
        requirePkce,
        accessTokenTtl,
        idTokenTtl,
        refreshTokenTtl,
        requireMfa,
        mfaMethod,
        redirectUris,
        postLogoutRedirectUris,
        scopes,
        grantTypes,
        null);
  }
}
