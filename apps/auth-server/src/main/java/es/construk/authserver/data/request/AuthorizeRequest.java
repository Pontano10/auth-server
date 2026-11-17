package es.construk.authserver.data.request;

import java.io.Serializable;
import lombok.Builder;
import lombok.Value;

@Value
@Builder(toBuilder = true)
@lombok.AllArgsConstructor
public class AuthorizeRequest implements Serializable {
  private static final long serialVersionUID = 1L;
  private String responseType;
  private String clientId;
  private String redirectUri;
  private String scope;
  private String state;
  private String nonce;
  private String codeChallenge;
  private String codeChallengeMethod;
  private String prompt;
  private Long maxAge;
  private String requestObject;
  private String requestUri;
  private String resource;
  private String responseMode;
  private String idTokenHint;
  private String claims;
  private String acrValues;

  /** Source compatibility for authorization calls built before claims support was added. */
  public AuthorizeRequest(
      String responseType,
      String clientId,
      String redirectUri,
      String scope,
      String state,
      String nonce,
      String codeChallenge,
      String codeChallengeMethod,
      String prompt,
      Long maxAge,
      String requestObject,
      String requestUri,
      String resource,
      String responseMode,
      String idTokenHint) {
    this(
        responseType,
        clientId,
        redirectUri,
        scope,
        state,
        nonce,
        codeChallenge,
        codeChallengeMethod,
        prompt,
        maxAge,
        requestObject,
        requestUri,
        resource,
        responseMode,
        idTokenHint,
        null);
  }

  /** Source compatibility for authorization calls built before `acr_values` support was added. */
  public AuthorizeRequest(
      String responseType,
      String clientId,
      String redirectUri,
      String scope,
      String state,
      String nonce,
      String codeChallenge,
      String codeChallengeMethod,
      String prompt,
      Long maxAge,
      String requestObject,
      String requestUri,
      String resource,
      String responseMode,
      String idTokenHint,
      String claims) {
    this(
        responseType,
        clientId,
        redirectUri,
        scope,
        state,
        nonce,
        codeChallenge,
        codeChallengeMethod,
        prompt,
        maxAge,
        requestObject,
        requestUri,
        resource,
        responseMode,
        idTokenHint,
        claims,
        null);
  }

  public boolean hasPrompt(String value) {
    return prompt != null && java.util.Arrays.asList(prompt.split(" ")).contains(value);
  }
}
