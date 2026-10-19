package es.construk.e2e.demo;

import es.construk.auth.rs.AuthRsConfiguration;
import es.construk.auth.rs.BearerAuthenticationManager;
import es.construk.auth.rs.DynamicAuthConfigurer;
import es.construk.auth.rs.EndpointPolicyClient;
import es.construk.auth.rs.VerifiedBearer;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Example API protected only by auth-rs-lib: the library validates bearer tokens (introspection
 * at the OP, auth.server.bearer.*), resolves the DEMO roles and loads the endpoint policies of
 * the DEMO_API audience through {@link EndpointPolicyClient}.
 */
@SpringBootApplication
@Import(AuthRsConfiguration.class)
@RestController
public class DemoResourceServer {

  public static void main(String[] args) {
    SpringApplication.run(DemoResourceServer.class, args);
  }

  @Bean
  SecurityFilterChain api(
      HttpSecurity http, EndpointPolicyClient policies, BearerAuthenticationManager bearer)
      throws Exception {
    return http.csrf(csrf -> csrf.disable())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(
            authz -> {
              authz.requestMatchers("/api/health").permitAll();
              DynamicAuthConfigurer.applyRules(authz, policies);
            })
        .oauth2ResourceServer(oauth -> oauth.authenticationManagerResolver(request -> bearer))
        .build();
  }

  @GetMapping("/api/health")
  Map<String, String> health() {
    return Map.of("status", "UP");
  }

  @GetMapping("/api/greeting")
  Map<String, Object> greeting(Authentication authentication) {
    VerifiedBearer bearer = (VerifiedBearer) authentication.getPrincipal();
    return Map.of(
        "message", "Hola desde la API de ejemplo",
        "sub", authentication.getName(),
        "client_id", bearer.clientId(),
        "authorities",
            authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .sorted()
                .toList());
  }
}
