package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.AttributeDef;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.UserAttributeRepository;
import es.construk.authserver.util.OAuthScopes;
import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * The custom attributes of the resource's app, in access tokens whose scope includes {@code
 * attributes}. Without that scope, or without values, the token carries nothing extra.
 */
@Component
@RequiredArgsConstructor
public class AttributeClaims implements AccessTokenClaimsCustomizer {
  public static final String CLAIM = "urn:construk:auth:attributes:v1";
  public static final String SCOPE = "attributes";
  private final UserAttributeRepository values;
  private final AudienceRepository audiences;

  @Override
  @Transactional(readOnly = true)
  public Map<String, Object> claims(Client client, String subject, String scope, String audience) {
    if (scope == null || !OAuthScopes.parse(scope).contains(SCOPE)) return Map.of();
    String app =
        audiences
            .findByAud(audience)
            .map(a -> a.getApp().getCode())
            .orElse(client.getApp() == null ? null : client.getApp().getCode());
    if (app == null) return Map.of();
    Map<String, Object> attributes = new LinkedHashMap<>();
    for (var v : values.findForUserAndApp(subject, app))
      attributes.put(v.getDef().getKey(), typed(v.getDef().getType(), v.getValue()));
    return attributes.isEmpty() ? Map.of() : Map.of(CLAIM, attributes);
  }

  static Object typed(AttributeDef.Type type, String value) {
    return switch (type) {
      case NUMBER -> new BigDecimal(value);
      case BOOLEAN -> Boolean.parseBoolean(value);
      default -> value;
    };
  }
}
