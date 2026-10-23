package es.construk.authserver.service;

import es.construk.authserver.data.internal.TokenIntrospectionResult;
import es.construk.authserver.jpa.repository.AudienceRepository;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class IntrospectionService {
  private final ClientAuthenticationService clientAuthenticationService;
  private final TokenIntrospectionService tokenIntrospectionService;
  private final JwtService jwtService;
  private final AudienceRepository audienceRepository;

  @Transactional
  public Map<String, Object> introspect(
      String authorization, String tokenValue, String hint, String clientId, String clientSecret) {
    return introspect(authorization, tokenValue, hint, clientId, clientSecret, null, null);
  }

  @Transactional
  public Map<String, Object> introspect(
      String authorization,
      String tokenValue,
      String hint,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion) {
    var caller =
        clientAuthenticationService.authenticate(
            authorization, clientId, clientSecret, clientAssertionType, clientAssertion);
    if (!caller.isConfidential())
      throw new es.construk.authserver.exception.OAuthClientAuthException();
    // This HTTP endpoint is consumed by resource servers. It introspects access tokens only;
    // a refresh token must never acquire bearer permissions through external introspection.
    TokenIntrospectionResult introspectResult =
        tokenIntrospectionService.introspect(tokenValue, "access_token");
    if (!introspectResult.active()
        || (!caller.getClientId().equals(introspectResult.clientId())
            && !audienceRepository
                .findAudValuesByClientId(caller.getClientId())
                .contains(introspectResult.audience()))) {
      return Map.of("active", false);
    }
    // Respuesta RFC7662 (campos recomendados)
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("active", true);
    result.put("client_id", introspectResult.clientId());
    result.put("token_type", introspectResult.tokenType()); // "Bearer"
    result.put("scope", introspectResult.scope()); // espacio-separado
    result.put("sub", introspectResult.sub());
    result.put("exp", introspectResult.exp().getEpochSecond());
    result.put("iat", introspectResult.iat().getEpochSecond());
    if (introspectResult.audience() != null) {
      result.put("aud", introspectResult.audience());
    }
    result.put("iss", jwtService.getIssuer());
    // claims del usuario (profile/email...) si estaban en el scope
    if (introspectResult.claims() != null && !introspectResult.claims().isEmpty()) {
      result.putAll(introspectResult.claims());
    }
    List<String> authorities =
        introspectResult.authorities().stream().map(GrantedAuthority::getAuthority).toList();
    result.put("authorities", authorities);
    return result;
  }
}
