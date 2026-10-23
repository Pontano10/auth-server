package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

class PasswordRecoveryConfigurationTest {
  @Configuration(proxyBeanMethods = false)
  @EnableConfigurationProperties(PasswordRecoveryProperties.class)
  static class ConfigurationUnderTest {}

  final ApplicationContextRunner context =
      new ApplicationContextRunner().withUserConfiguration(ConfigurationUnderTest.class);

  @Test
  void recoveryLimitsHaveSafeDefaultsAndPermitBoundedCustomization() {
    context.run(
        app -> {
          assertNull(app.getStartupFailure());
          var p = app.getBean(PasswordRecoveryProperties.class);
          assertTrue(p.isEnabled());
          assertEquals(900, p.getTokenLifetimeSeconds());
          assertEquals(60, p.getResendSeconds());
          assertEquals(5, p.getRequestsPerHour());
        });
    context
        .withPropertyValues(
            "identity.recovery.enabled=false",
            "identity.recovery.token-lifetime-seconds=300",
            "identity.recovery.resend-seconds=30",
            "identity.recovery.requests-per-hour=1")
        .run(
            app -> {
              assertNull(app.getStartupFailure());
              var p = app.getBean(PasswordRecoveryProperties.class);
              assertFalse(p.isEnabled());
              assertEquals(300, p.getTokenLifetimeSeconds());
              assertEquals(30, p.getResendSeconds());
              assertEquals(1, p.getRequestsPerHour());
            });
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "identity.recovery.token-lifetime-seconds=299",
        "identity.recovery.token-lifetime-seconds=1801",
        "identity.recovery.resend-seconds=29",
        "identity.recovery.resend-seconds=3601",
        "identity.recovery.requests-per-hour=0",
        "identity.recovery.requests-per-hour=11"
      })
  void unsafeLimitsFailAtStartup(String property) {
    context.withPropertyValues(property).run(app -> assertNotNull(app.getStartupFailure()));
  }
}
