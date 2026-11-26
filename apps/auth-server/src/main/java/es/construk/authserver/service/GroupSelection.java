package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.UserGroup;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.util.OAuthScopes;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Multigrupo (P2.22). For a client whose {@link es.construk.authserver.jpa.entity.GroupMode} is
 * selectable, a {@code group:<slug>} scope does not need to be listed in its allowed scopes: it is
 * accepted for any group the person belongs to, at most one at a time. Membership is checked when
 * the token is issued, never trusted from the request. Clients in mode {@code ALL} keep the exact
 * per-client scope list and every rule they had before.
 */
@Component
@RequiredArgsConstructor
public class GroupSelection {
  /** Same syntax as a group code ({@code GroupService}). */
  public static final Pattern SLUG = Pattern.compile("^[a-z][a-z0-9_-]{1,39}$");

  private final UserGroupRepository groups;
  private final es.construk.authserver.jpa.repository.ClientRepository clients;

  /** The client's group mode; an unknown client behaves as before ({@code ALL}). */
  @Transactional(readOnly = true)
  public es.construk.authserver.jpa.entity.GroupMode modeOf(String clientId) {
    if (clientId == null) return es.construk.authserver.jpa.entity.GroupMode.ALL;
    return clients
        .findById(clientId)
        .map(Client::getGroupMode)
        .orElse(es.construk.authserver.jpa.entity.GroupMode.ALL);
  }

  public static boolean selectable(Client client) {
    return client != null && client.getGroupMode() != null && client.getGroupMode().selectable();
  }

  public static boolean isSelector(String scope) {
    return scope.startsWith(GroupClaims.GROUP_SCOPE_PREFIX);
  }

  /** The scope without any {@code group:} selector (canonical order kept). */
  public static String withoutSelectors(String scope) {
    if (scope == null) return null;
    Set<String> rest = new LinkedHashSet<>();
    for (String s : OAuthScopes.parse(scope)) if (!isSelector(s)) rest.add(s);
    return String.join(" ", rest);
  }

  /** The single selected group of a scope, or null. */
  public static String selected(String scope) {
    var active = GroupClaims.activeGroups(scope);
    return active.size() == 1 ? active.iterator().next() : null;
  }

  /** The scope with {@code slug} as its only selector ({@code null} removes the selector). */
  public static String withSelector(String scope, String slug) {
    String base = withoutSelectors(scope);
    if (slug == null) return base;
    return base.isEmpty()
        ? GroupClaims.GROUP_SCOPE_PREFIX + slug
        : base + " " + GroupClaims.GROUP_SCOPE_PREFIX + slug;
  }

  /**
   * True when every scope is allowed for the client. A selectable client may add one well formed
   * selector that is not in its list; more than one selector is refused for it.
   */
  public static boolean allowed(Client client, Set<String> allowedScopes, Set<String> requested) {
    if (!selectable(client)) return allowedScopes.containsAll(requested);
    int selectors = 0;
    for (String s : requested) {
      if (isSelector(s)) {
        selectors++;
        if (!SLUG.matcher(s.substring(GroupClaims.GROUP_SCOPE_PREFIX.length())).matches())
          return false;
      } else if (!allowedScopes.contains(s)) return false;
    }
    return selectors <= 1;
  }

  /** Enabled groups of the person, by code. */
  @Transactional(readOnly = true)
  public List<UserGroup> activeGroups(String userId) {
    return userId == null ? List.of() : groups.findActiveForUser(userId);
  }

  @Transactional(readOnly = true)
  public boolean isActiveMember(String userId, String slug) {
    return slug != null
        && activeGroups(userId).stream().anyMatch(g -> g.getSlug().equals(slug));
  }
}
