package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * The roles a user holds: their own plus those inherited from enabled groups. When the token scope
 * names an active group ({@code group:<slug>}), only the roles inherited from that group are added;
 * the user's own roles always stay.
 */
@Component
@RequiredArgsConstructor
public class EffectiveRoles {
  private final UserRoleRepository userRoles;
  private final UserGroupRepository groups;

  public List<UserRole> forUser(String userId) {
    return forUser(userId, null);
  }

  @Transactional(readOnly = true)
  public List<UserRole> forUser(String userId, String scope) {
    var active = GroupClaims.activeGroups(scope);
    var result = new ArrayList<>(userRoles.findByIdUserId(userId));
    var have = new HashSet<Long>();
    result.forEach(r -> have.add(r.getRole().getId()));
    var inheritedRoles =
        active.isEmpty()
            ? groups.findInheritedRoles(userId)
            : groups.findInheritedRolesInGroups(userId, active);
    for (var role : inheritedRoles) {
      if (!have.add(role.getId())) continue;
      // Inherited, not stored: only the role is read by the callers.
      var inherited = new UserRole();
      inherited.setRole(role);
      result.add(inherited);
    }
    return result;
  }
}
