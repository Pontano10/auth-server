package es.construk.authserver.config;

import es.construk.authserver.web.AuthorizationSessionLockFilter;
import es.construk.authserver.web.JdbcAuthorizationSessionLockManager;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.session.web.http.SessionRepositoryFilter;

/** Register before Spring Session so every node loads the session only after taking its lock. */
@Configuration
@ConditionalOnProperty(name = "app.shared-state.mode", havingValue = "jdbc", matchIfMissing = true)
public class AuthorizationSessionLockConfiguration {
  @Bean
  FilterRegistrationBean<AuthorizationSessionLockFilter> authorizationSessionLockFilter(
      JdbcAuthorizationSessionLockManager locks,
      org.springframework.core.env.Environment environment) {
    var filter =
        new AuthorizationSessionLockFilter(
            locks,
            environment.getProperty("server.servlet.session.cookie.name", "JSESSIONID"));
    var registration = new FilterRegistrationBean<>(filter);
    registration.setName("authorizationSessionLockFilter");
    registration.setOrder(SessionRepositoryFilter.DEFAULT_ORDER - 1);
    registration.addUrlPatterns("/*");
    return registration;
  }
}
