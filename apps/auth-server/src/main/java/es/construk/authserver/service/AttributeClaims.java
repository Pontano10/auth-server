package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.AttributeDef;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.AttributeDefRepository;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.ClientAttributeRepository;
import es.construk.authserver.jpa.repository.GroupAttributeRepository;
import es.construk.authserver.jpa.repository.UserAttributeRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.util.OAuthScopes;
import java.math.BigDecimal;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * The custom attributes of the resource's app, in access tokens whose scope includes {@code
 * attributes}. Each attribute carries its effective value, resolved by levels: the user's own value,
 * else the active group's, else the requesting client's, else the app's default. The active group is
 * the one selected with a {@code group:<slug>} scope or, without a selection, the user's only enabled
 * group; with several groups and no selection the group level is skipped (the group claim still
 * lists every group). Without the scope, or without any value, the token carries nothing extra.
 */
@Component
@RequiredArgsConstructor
public class AttributeClaims implements AccessTokenClaimsCustomizer {
  public static final String CLAIM = "urn:construk:auth:attributes:v1";
  public static final String SCOPE = "attributes";
  private final UserAttributeRepository values;
  private final GroupAttributeRepository groupValues;
  private final ClientAttributeRepository clientValues;
  private final AttributeDefRepository defs;
  private final UserGroupRepository groups;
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
    var appDefs = defs.findByApp_CodeOrderByKey(app);
    if (appDefs.isEmpty()) return Map.of();
    Map<Long, String> resolved = new HashMap<>();
    for (var def : appDefs)
      if (def.getDefaultValue() != null) resolved.put(def.getId(), def.getDefaultValue());
    if (client.getClientId() != null)
      for (var v : clientValues.findForClientAndApp(client.getClientId(), app))
        resolved.put(v.getDef().getId(), v.getValue());
    var active = GroupClaims.activeGroups(scope);
    var candidates =
        groups.findActiveForUser(subject).stream()
            .filter(g -> active.isEmpty() || active.contains(g.getSlug()))
            .toList();
    if (candidates.size() == 1)
      for (var v : groupValues.findForGroupAndApp(candidates.get(0).getId(), app))
        resolved.put(v.getDef().getId(), v.getValue());
    for (var v : values.findForUserAndApp(subject, app)) resolved.put(v.getDef().getId(), v.getValue());
    if (resolved.isEmpty()) return Map.of();
    Map<String, Object> attributes = new LinkedHashMap<>();
    for (var def : appDefs) {
      String value = resolved.get(def.getId());
      if (value != null) attributes.put(def.getKey(), typed(def.getType(), value));
    }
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
