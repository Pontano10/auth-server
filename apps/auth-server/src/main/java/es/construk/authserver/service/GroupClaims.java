package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.GroupAttributeRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.util.OAuthScopes;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * The user's enabled groups with the group attributes of the resource's app, in access tokens whose
 * scope includes {@code attributes}. Each entry is {@code {slug, name, attributes}}; a user in
 * several groups gets one entry per group and the client app picks the one it needs by slug. Group
 * values never override the user's own attributes: they live in their own claim. With a scope
 * {@code group:<slug>} only that group is included (the user's active group).
 */
@Component
@RequiredArgsConstructor
public class GroupClaims implements AccessTokenClaimsCustomizer {
  public static final String CLAIM = "urn:construk:auth:groups:v1";
  public static final String GROUP_SCOPE_PREFIX = "group:";
  private final UserGroupRepository groups;
  private final GroupAttributeRepository values;
  private final AudienceRepository audiences;

  @Override
  @Transactional(readOnly = true)
  public Map<String, Object> claims(Client client, String subject, String scope, String audience) {
    if (scope == null) return Map.of();
    var scopes = OAuthScopes.parse(scope);
    if (!scopes.contains(AttributeClaims.SCOPE)) return Map.of();
    // A scope group:<slug> makes that group the active one: only it reaches the token. The client
    // can only ask for it if an administrator added that exact scope to its allowed scopes.
    java.util.Set<String> active = new java.util.HashSet<>();
    for (String s : scopes) if (s.startsWith(GROUP_SCOPE_PREFIX)) active.add(s.substring(GROUP_SCOPE_PREFIX.length()));
    String app =
        audiences
            .findByAud(audience)
            .map(a -> a.getApp().getCode())
            .orElse(client.getApp() == null ? null : client.getApp().getCode());
    if (app == null) return Map.of();
    List<Map<String, Object>> entries = new ArrayList<>();
    for (var g : groups.findActiveForUser(subject)) {
      if (!active.isEmpty() && !active.contains(g.getSlug())) continue;
      Map<String, Object> attributes = new LinkedHashMap<>();
      for (var v : values.findForGroupAndApp(g.getId(), app))
        attributes.put(v.getDef().getKey(), AttributeClaims.typed(v.getDef().getType(), v.getValue()));
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("slug", g.getSlug());
      entry.put("name", g.getName());
      entry.put("attributes", attributes);
      entries.add(entry);
    }
    return entries.isEmpty() ? Map.of() : Map.of(CLAIM, entries);
  }
}
