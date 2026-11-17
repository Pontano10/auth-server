package es.construk.authserver.util;

import es.construk.authserver.data.request.AuthorizeRequest;
import java.util.Map;
import java.util.Optional;
import org.springframework.web.util.UriComponentsBuilder;

/** One representation for login, consent and MFA continuations. */
public final class AuthorizeRequests {
  private AuthorizeRequests() {}

  public static AuthorizeRequest from(Map<String, String[]> parameters) {
    if (parameters.entrySet().stream()
        .anyMatch(
            entry ->
                !"resource".equals(entry.getKey())
                    && (entry.getValue() == null || entry.getValue().length != 1)))
      throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
    String resource = ResourceIndicators.singleRaw(parameters);
    String age = value(parameters, "max_age");
    Long maxAge = null;
    if (age != null) {
      try {
        maxAge = Long.valueOf(age);
      } catch (NumberFormatException ex) {
        throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
      }
    }
    return new AuthorizeRequest(
        value(parameters, "response_type"),
        value(parameters, "client_id"),
        value(parameters, "redirect_uri"),
        value(parameters, "scope"),
        value(parameters, "state"),
        value(parameters, "nonce"),
        value(parameters, "code_challenge"),
        value(parameters, "code_challenge_method"),
        value(parameters, "prompt"),
        maxAge,
        value(parameters, "request"),
        value(parameters, "request_uri"),
        resource,
        value(parameters, "response_mode"),
        value(parameters, "id_token_hint"),
        value(parameters, "claims"),
        value(parameters, "acr_values"));
  }

  private static String value(Map<String, String[]> values, String name) {
    return OAuthParameters.single(values, name);
  }

  public static String uri(AuthorizeRequest r) {
    return UriComponentsBuilder.fromPath("/authorize")
        .queryParam("response_type", r.getResponseType())
        .queryParam("client_id", r.getClientId())
        .queryParam("redirect_uri", r.getRedirectUri())
        .queryParam("scope", r.getScope())
        .queryParamIfPresent("state", Optional.ofNullable(r.getState()))
        .queryParamIfPresent("nonce", Optional.ofNullable(r.getNonce()))
        .queryParamIfPresent("code_challenge", Optional.ofNullable(r.getCodeChallenge()))
        .queryParamIfPresent(
            "code_challenge_method", Optional.ofNullable(r.getCodeChallengeMethod()))
        .queryParamIfPresent("prompt", Optional.ofNullable(r.getPrompt()))
        .queryParamIfPresent("max_age", Optional.ofNullable(r.getMaxAge()))
        .queryParamIfPresent("resource", Optional.ofNullable(r.getResource()))
        .queryParamIfPresent("response_mode", Optional.ofNullable(r.getResponseMode()))
        .queryParamIfPresent("id_token_hint", Optional.ofNullable(r.getIdTokenHint()))
        .queryParamIfPresent("claims", Optional.ofNullable(r.getClaims()))
        .queryParamIfPresent("acr_values", Optional.ofNullable(r.getAcrValues()))
        .build()
        .encode()
        .toUriString();
  }
}
