package es.construk.authserver.config;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.ShallowEtagHeaderFilter;

/**
 * Content-based ETags for the login pages' public files. They are served with {@code no-cache}
 * (see {@code SecurityHeadersFilter}), so the browser asks on each visit and gets a 304 without a
 * body while the file is unchanged. The ETag comes from the content, not from the file date: the
 * build is reproducible and every release carries the same date.
 */
@Configuration
public class StaticEtagConfig {

  @Bean
  FilterRegistrationBean<ShallowEtagHeaderFilter> staticEtagFilter() {
    var registration = new FilterRegistrationBean<>(new ShallowEtagHeaderFilter());
    registration.addUrlPatterns("/assets/*", "/construk.svg");
    registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 20);
    registration.setName("staticEtagFilter");
    return registration;
  }
}
