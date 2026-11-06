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

/** The roles a user holds: their own plus those inherited from enabled groups. */
@Component
@RequiredArgsConstructor
public class EffectiveRoles {
  private final UserRoleRepository userRoles;
  private final UserGroupRepository groups;

  @Transactional(readOnly = true)
  public List<UserRole> forUser(String userId) {
    var result = new ArrayList<>(userRoles.findByIdUserId(userId));
    var have = new HashSet<Long>();
    result.forEach(r -> have.add(r.getRole().getId()));
    for (var role : groups.findInheritedRoles(userId)) {
      if (!have.add(role.getId())) continue;
      // Inherited, not stored: only the role is read by the callers.
      var inherited = new UserRole();
      inherited.setRole(role);
      result.add(inherited);
    }
    return result;
  }
}
