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
 * {@code group:<slug>} only that group is included (the user's active group), and
 * {@link EffectiveRoles} inherits roles only from it.
 */
@Component
@RequiredArgsConstructor
public class GroupClaims implements AccessTokenClaimsCustomizer {
  public static final String CLAIM = "urn:construk:auth:groups:v1";
  public static final String GROUP_SCOPE_PREFIX = "group:";
  private final UserGroupRepository groups;
  private final GroupAttributeRepository values;
  private final AudienceRepository audiences;

  /** Slugs named by {@code group:<slug>} scopes; empty when the app works with all groups. */
  public static java.util.Set<String> activeGroups(String scope) {
    if (scope == null) return java.util.Set.of();
    java.util.Set<String> active = new java.util.HashSet<>();
    for (String s : OAuthScopes.parse(scope))
      if (s.startsWith(GROUP_SCOPE_PREFIX)) active.add(s.substring(GROUP_SCOPE_PREFIX.length()));
    return active;
  }

  /** True when derived scopes keep or narrow the parent's group selector restriction. */
  public static boolean groupSelectorsAreSubset(String parentScope, String derivedScope) {
    var parentGroups = activeGroups(parentScope);
    if (parentGroups.isEmpty()) return true;
    var derivedGroups = activeGroups(derivedScope);
    return !derivedGroups.isEmpty() && parentGroups.containsAll(derivedGroups);
  }

  @Override
  @Transactional(readOnly = true)
  public Map<String, Object> claims(Client client, String subject, String scope, String audience) {
    if (scope == null) return Map.of();
    var scopes = OAuthScopes.parse(scope);
    if (!scopes.contains(AttributeClaims.SCOPE)) return Map.of();
    // A scope group:<slug> makes that group the active one: only it reaches the token. The client
    // can only ask for it if an administrator added that exact scope to its allowed scopes.
    var active = activeGroups(scope);
    String app =
        audiences
            .findByAud(audience)
            .map(a -> a.getApp().getCode())
            .orElse(client.getApp() == null ? null : client.getApp().getCode());
    if (app == null) return Map.of();
    var selected =
        groups.findActiveForUser(subject).stream()
            .filter(g -> active.isEmpty() || active.contains(g.getSlug()))
            .toList();
    if (selected.isEmpty()) return Map.of();
    // One query for the values of every selected group, not one per group (P2.24).
    Map<Long, List<es.construk.authserver.jpa.entity.GroupAttribute>> byGroup =
        values.findForGroupsAndApp(selected.stream().map(g -> g.getId()).toList(), app).stream()
            .collect(java.util.stream.Collectors.groupingBy(v -> v.getGroupId()));
    List<Map<String, Object>> entries = new ArrayList<>();
    for (var g : selected) {
      Map<String, Object> attributes = new LinkedHashMap<>();
      for (var v : byGroup.getOrDefault(g.getId(), List.of()))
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
