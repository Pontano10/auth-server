package es.construk.auth.rs;

import java.time.Duration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.http.client.support.BasicAuthenticationInterceptor;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestTemplate;

@Configuration
@EnableConfigurationProperties(AuthProperties.class)
public class AuthRsConfiguration {

  @Bean
  RestTemplate authRestTemplate(AuthProperties props) {
    if (!StringUtils.hasText(props.getClientId())
        || !StringUtils.hasText(props.getClientSecret())) {
      throw new IllegalStateException(
          "auth.server.client-id and auth.server.client-secret must be configured");
    }
    RestTemplate restTemplate = plainRestTemplate(props);
    restTemplate
        .getInterceptors()
        .add(
            new BasicAuthenticationInterceptor(
                props.getClientId().trim(), props.getClientSecret()));
    return restTemplate;
  }

  /** Same timeouts and redirect policy, without client credentials (discovery and JWKS). */
  static RestTemplate plainRestTemplate(AuthProperties props) {

    SimpleClientHttpRequestFactory requestFactory =
        new SimpleClientHttpRequestFactory() {
          @Override
          protected void prepareConnection(java.net.HttpURLConnection connection, String method)
              throws java.io.IOException {
            super.prepareConnection(connection, method);
            // Policy permissions and Basic credentials must stay at the configured endpoint.
            connection.setInstanceFollowRedirects(false);
          }
        };
    requestFactory.setConnectTimeout(
        toTimeoutMillis(props.getConnectTimeout(), Duration.ofSeconds(2)));
    requestFactory.setReadTimeout(toTimeoutMillis(props.getReadTimeout(), Duration.ofSeconds(5)));

    RestTemplate restTemplate = new RestTemplate(requestFactory);
    ClientHttpRequestInterceptor acceptJson =
        (request, body, execution) -> {
          if (!request.getHeaders().containsKey(HttpHeaders.ACCEPT)) {
            request.getHeaders().setAccept(Compat.list(MediaType.APPLICATION_JSON));
          }
          return execution.execute(request, body);
        };
    restTemplate.getInterceptors().add(acceptJson);
    return restTemplate;
  }

  @Bean
  public EndpointPolicyClient endpointPolicyClient(
      RestTemplate authRestTemplate, AuthProperties props) {
    props.effectivePolicyCacheTtl(); // fail startup on a TTL above the documented maximum
    return new EndpointPolicyClient(authRestTemplate, props);
  }

  /** Fails startup when {@code auth.server.bearer.*} is incomplete or unsafe. */
  @Bean
  public BearerSettings authBearerSettings(AuthProperties props) {
    return props.resolveBearer();
  }

  /** Present only when {@code auth.server.bearer.mode} is INTROSPECTION or JWT. */
  @Bean
  @Conditional(BearerEnabled.class)
  public BearerTokenValidator authBearerTokenValidator(
      BearerSettings authBearerSettings, RestTemplate authRestTemplate, AuthProperties props) {
    switch (authBearerSettings.mode()) {
      case INTROSPECTION:
        return new IntrospectionBearerTokenValidator(authBearerSettings, authRestTemplate);
      case JWT:
        return JwtBearerTokenValidator.create(authBearerSettings, plainRestTemplate(props));
      default:
        throw new IllegalStateException("Bearer validation is disabled");
    }
  }

  @Bean
  @Conditional(BearerEnabled.class)
  public BearerAuthenticationManager authBearerAuthenticationManager(
      BearerTokenValidator authBearerTokenValidator, BearerSettings authBearerSettings) {
    return new BearerAuthenticationManager(authBearerTokenValidator, authBearerSettings);
  }

  static final class BearerEnabled implements Condition {
    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
      String mode = context.getEnvironment().getProperty("auth.server.bearer.mode");
      return StringUtils.hasText(mode) && !"NONE".equalsIgnoreCase(mode.trim());
    }
  }

  private static int toTimeoutMillis(Duration configured, Duration defaultTimeout) {
    Duration effective =
        (configured == null || configured.isZero() || configured.isNegative())
            ? defaultTimeout
            : configured;
    long millis = effective.toMillis();
    if (millis > Integer.MAX_VALUE) {
      return Integer.MAX_VALUE;
    }
    return (int) Math.max(1, millis);
  }
}
