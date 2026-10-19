package es.construk.auth.rs;

import java.time.Clock;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

/**
 * {@link BearerMode#INTROSPECTION}: asks Auth Server (RFC 7662) about each token, authenticated as
 * the confidential client of the audience. Auth Server only activates access tokens, so refresh
 * and ID tokens come back inactive. The answer must also name this issuer and audience.
 */
public class IntrospectionBearerTokenValidator implements BearerTokenValidator {

  private static final ParameterizedTypeReference<Map<String, Object>> JSON =
      new ParameterizedTypeReference<>() {};

  private final BearerSettings settings;
  private final RestTemplate authRestTemplate;
  private final Clock clock;

  /**
   * @param settings resolved settings in {@link BearerMode#INTROSPECTION}
   * @param authRestTemplate client from {@link AuthRsConfiguration}: Basic credentials, finite
   *     timeouts and no redirects
   */
  public IntrospectionBearerTokenValidator(BearerSettings settings, RestTemplate authRestTemplate) {
    this(settings, authRestTemplate, Clock.systemUTC());
  }

  IntrospectionBearerTokenValidator(
      BearerSettings settings, RestTemplate authRestTemplate, Clock clock) {
    if (settings == null || settings.mode() != BearerMode.INTROSPECTION) {
      throw new IllegalArgumentException("Introspection settings required");
    }
    this.settings = settings;
    this.authRestTemplate = authRestTemplate;
    this.clock = clock;
  }

  @Override
  public VerifiedBearer validate(String token) throws InvalidBearerException {
    if (token == null || token.isBlank()) throw new InvalidBearerException("Missing bearer");
    var form = new LinkedMultiValueMap<String, String>();
    form.add("token", token);
    form.add("token_type_hint", "access_token");
    var headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    Map<String, Object> body;
    try {
      var response =
          authRestTemplate.exchange(
              settings.introspectionUri(), HttpMethod.POST, new HttpEntity<>(form, headers), JSON);
      if (!response.getStatusCode().is2xxSuccessful()) {
        throw new InvalidBearerException("Introspection failed");
      }
      body = response.getBody();
    } catch (RestClientException ex) {
      // Fail closed: an unreachable OP never turns into an accepted token.
      throw new InvalidBearerException("Introspection unavailable", ex);
    }
    if (body == null || !Boolean.TRUE.equals(body.get("active"))) {
      throw new InvalidBearerException("Token not active");
    }
    return BearerClaims.verify(body, settings, clock.instant());
  }
}
