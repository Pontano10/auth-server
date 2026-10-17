package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.service.BackchannelDestinationPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.*;

class BackchannelConfigurationTest {
  @Configuration(proxyBeanMethods = false)
  @EnableConfigurationProperties({BackchannelProperties.class, OutboxProperties.class})
  @Import(BackchannelDestinationPolicy.class)
  static class ConfigurationUnderTest {}

  final ApplicationContextRunner context =
      new ApplicationContextRunner().withUserConfiguration(ConfigurationUnderTest.class);

  @Test
  void
      realBindingPreservesHttpsOriginMapKeysAndPermitsPrivateNetworksOnlyByExplicitConfiguration() {
    context
        .withInitializer(
            app ->
                app.getEnvironment()
                    .getPropertySources()
                    .addFirst(
                        new org.springframework.core.env.MapPropertySource(
                            "egress-fixture",
                            java.util.Map.of(
                                "oidc.backchannel.destinations[https://rp.example][0]",
                                "10.20.30.40"))))
        .withPropertyValues("identity.outbox.max-attempts=2", "identity.outbox.retry-seconds=1")
        .run(
            app -> {
              if (app.getStartupFailure() != null)
                throw new AssertionError(app.getStartupFailure());
              var properties = app.getBean(OutboxProperties.class);
              assertEquals(2, properties.getMaxAttempts());
              assertEquals(1, properties.getRetrySeconds());
              assertEquals(
                  "10.20.30.40",
                  app.getBean(BackchannelDestinationPolicy.class)
                      .destination("https://rp.example/logout")
                      .addresses()
                      .getFirst()
                      .getHostAddress());
              assertThrows(
                  IllegalArgumentException.class,
                  () ->
                      app.getBean(BackchannelDestinationPolicy.class)
                          .validate("https://metadata.invalid/"));
            });
  }

  @ParameterizedTest
  @ValueSource(
      strings = {"max-attempts=0", "max-attempts=11", "retry-seconds=0", "retry-seconds=3601"})
  void invalidRetryConfigurationFailsBeforeServingRequests(String property) {
    context
        .withPropertyValues("identity.outbox." + property)
        .run(app -> assertNotNull(app.getStartupFailure()));
  }
}
