package es.construk.authserver.config;

import es.construk.authserver.data.internal.TokenIntrospectionResult;
import es.construk.authserver.service.TokenIntrospectionService;
import java.util.*;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.resource.introspection.*;

@Configuration
public class OpaqueTokenIntrospectorCustom {

  @Bean
  OpaqueTokenIntrospector opaqueTokenIntrospector(
      TokenIntrospectionService tokenIntrospectionService) {
    return tokenValue -> {
      TokenIntrospectionResult introspectResult =
          tokenIntrospectionService.introspect(tokenValue, "access_token");
      if (!introspectResult.active()) {
        throw new BadOpaqueTokenException("Token not active");
      }
      Map<String, Object> claims = new LinkedHashMap<>(introspectResult.claims());
      if (introspectResult.audience() != null) {
        claims.putIfAbsent("aud", introspectResult.audience());
      }
      claims.put(
          "authorities",
          introspectResult.authorities().stream().map(GrantedAuthority::getAuthority).toList());
      List<GrantedAuthority> authorities = introspectResult.authorities();
      return new DefaultOAuth2AuthenticatedPrincipal(claims, authorities);
    };
  }
}
