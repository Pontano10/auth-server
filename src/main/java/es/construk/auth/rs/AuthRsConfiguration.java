package es.construk.auth.rs;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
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

    SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory() {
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
          if (!request.getHeaders().containsHeader(HttpHeaders.ACCEPT)) {
            request.getHeaders().setAccept(List.of(MediaType.APPLICATION_JSON));
          }
          return execution.execute(request, body);
        };
    restTemplate.getInterceptors().add(acceptJson);
    restTemplate
        .getInterceptors()
        .add(
            new BasicAuthenticationInterceptor(
                props.getClientId().trim(), props.getClientSecret()));
    return restTemplate;
  }

  @Bean
  public EndpointPolicyClient endpointPolicyClient(
      RestTemplate authRestTemplate, AuthProperties props) {
    return new EndpointPolicyClient(authRestTemplate, props);
  }

  /** Fails startup when {@code auth.server.bearer.*} is incomplete or unsafe. */
  @Bean
  public BearerSettings authBearerSettings(AuthProperties props) {
    return props.resolveBearer();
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
