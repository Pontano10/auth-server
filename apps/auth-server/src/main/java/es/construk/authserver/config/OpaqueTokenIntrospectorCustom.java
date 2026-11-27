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
      // RFC 9449 §7.2: a DPoP-bound token is never accepted as a bearer token.
      if (introspectResult.claims().get("cnf") != null && !presentedWithDPoP()) {
        throw new BadOpaqueTokenException("DPoP-bound token presented as bearer");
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

  /** Whether the current request carries its token in an `Authorization: DPoP` header. */
  static boolean presentedWithDPoP() {
    if (!(org.springframework.web.context.request.RequestContextHolder.getRequestAttributes()
        instanceof org.springframework.web.context.request.ServletRequestAttributes attributes))
      return false;
    String authorization = attributes.getRequest().getHeader("Authorization");
    return authorization != null && authorization.regionMatches(true, 0, "DPoP ", 0, 5);
  }
}
