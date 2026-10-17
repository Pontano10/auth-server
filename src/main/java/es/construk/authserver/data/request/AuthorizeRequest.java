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

  public boolean hasPrompt(String value) {
    return prompt != null && java.util.Arrays.asList(prompt.split(" ")).contains(value);
  }
}
