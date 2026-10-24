package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Versioned extension for resource authorization. Roles are restricted to the selected resource.
 */
@Component
@RequiredArgsConstructor
public class ApplicationAccessClaims implements AccessTokenClaimsCustomizer {
  public static final String CLAIM = "urn:construk:auth:authorization:v1";
  private final UserRoleRepository userRoles;
  private final AudienceRepository audiences;

  @Override
  public Map<String, Object> claims(Client client, String subject, String scope, String audience) {
    String app =
        audiences
            .findByAud(audience)
            .map(a -> a.getApp().getCode())
            .orElse(client.getApp() == null ? null : client.getApp().getCode());
    return Map.of(
        CLAIM,
        Map.of(
            "roles",
            roles(subject, app),
            "scopes",
            List.copyOf(es.construk.authserver.util.OAuthScopes.parse(scope))));
  }

  public List<String> roles(String subject, String app) {
    return roles(userRoles.findByIdUserId(subject), app);
  }

  public static List<String> roles(
      List<es.construk.authserver.jpa.entity.UserRole> assigned, String app) {
    var roles =
        new java.util.LinkedHashSet<>(
            assigned.stream()
                .filter(r -> Objects.equals(app, r.getRole().getApp().getCode()))
                .map(r -> "ROLE_" + r.getRole().getApp().getCode() + "_" + r.getRole().getName())
                .toList());
    if ("GLOBAL".equals(app)) roles.add("ROLE_GLOBAL_user");
    return List.copyOf(roles);
  }
}
