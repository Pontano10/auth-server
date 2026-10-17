package es.construk.e2e.demo;

import es.construk.auth.rs.AuthProperties;
import es.construk.auth.rs.AuthRsConfiguration;
import es.construk.auth.rs.DynamicAuthConfigurer;
import es.construk.auth.rs.EndpointPolicyClient;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.oauth2.server.resource.introspection.SpringOpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Example API protected by auth-rs-lib: bearer tokens are introspected online at the OP and the
 * endpoint policies of its audience come from auth-server through {@link EndpointPolicyClient}.
 */
@SpringBootApplication
@Import(AuthRsConfiguration.class)
@RestController
public class DemoResourceServer {

  public static void main(String[] args) {
    SpringApplication.run(DemoResourceServer.class, args);
  }

  @Bean
  SecurityFilterChain api(HttpSecurity http, EndpointPolicyClient policies) throws Exception {
    return http.csrf(csrf -> csrf.disable())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(
            authz -> {
              authz.requestMatchers("/api/health").permitAll();
              DynamicAuthConfigurer.applyRules(authz, policies);
            })
        .oauth2ResourceServer(oauth -> oauth.opaqueToken(token -> {}))
        .build();
  }

  @Bean
  OpaqueTokenIntrospector introspector(AuthProperties props) {
    String issuer = props.getIssuer().replaceAll("/+$", "");
    OpaqueTokenIntrospector delegate =
        SpringOpaqueTokenIntrospector.withIntrospectionUri(issuer + "/introspect")
            .clientId(props.getClientId())
            .clientSecret(props.getClientSecret())
            .build();
    return token -> {
      OAuth2AuthenticatedPrincipal principal = delegate.introspect(token);
      Object aud = principal.getAttribute("aud");
      Object iss = principal.getAttribute("iss");
      boolean audienceMatches =
          aud instanceof Collection<?> values
              ? values.contains(props.getAudience())
              : props.getAudience().equals(Objects.toString(aud, null));
      if (!audienceMatches || !issuer.equals(Objects.toString(iss, null))) {
        throw new BadOpaqueTokenException("Token issued for another audience or issuer");
      }
      List<GrantedAuthority> authorities = new ArrayList<>(principal.getAuthorities());
      for (String claim : List.of("authorities", "roles")) {
        if (principal.getAttribute(claim) instanceof Collection<?> values) {
          values.forEach(value -> authorities.add(new SimpleGrantedAuthority(value.toString())));
        }
      }
      return new DefaultOAuth2AuthenticatedPrincipal(
          principal.getName(), principal.getAttributes(), authorities);
    };
  }

  @GetMapping("/api/health")
  Map<String, String> health() {
    return Map.of("status", "UP");
  }

  @GetMapping("/api/greeting")
  Map<String, Object> greeting(@AuthenticationPrincipal OAuth2AuthenticatedPrincipal principal) {
    return Map.of(
        "message", "Hola desde la API de ejemplo",
        "sub", principal.getName(),
        "authorities",
            principal.getAuthorities().stream().map(GrantedAuthority::getAuthority).sorted().toList());
  }
}
