package es.construk.authserver.service;

import es.construk.authserver.data.internal.TokenIntrospectionResult;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.util.ClientAuthUtils;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class IntrospectionService {
  private final ClientRepository clientRepo;
  private final PasswordEncoder passwordEncoder;
  private final TokenIntrospectionService tokenIntrospectionService;
  private final JwtService jwtService;
  private final AudienceRepository audienceRepository;

  @Transactional
  public Map<String, Object> introspect(
      String authorization, String tokenValue, String hint, String clientId, String clientSecret) {
    var caller =
        ClientAuthUtils.authenticateClient(
            authorization, clientId, clientSecret, clientRepo, passwordEncoder);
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
    if (introspectResult.userClaims() != null && !introspectResult.userClaims().isEmpty()) {
      result.putAll(introspectResult.userClaims());
    }
    List<String> authorities =
        introspectResult.authorities().stream().map(GrantedAuthority::getAuthority).toList();
    result.put("authorities", authorities);
    return result;
  }
}
