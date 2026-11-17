package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Vínculo persona-aplicación: tiene algún rol de la aplicación, directo o heredado de un grupo. */
@Service
@RequiredArgsConstructor
public class AppUserLinks {
  private final UserRoleRepository userRoles;
  private final UserGroupRepository groups;

  @Transactional(readOnly = true)
  public Map<Long, App> appsOf(String userId) {
    Map<Long, App> apps = new LinkedHashMap<>();
    userRoles.findByIdUserId(userId).forEach(ur -> apps.put(ur.getRole().getApp().getId(), ur.getRole().getApp()));
    Optional.ofNullable(groups.findInheritedRoles(userId))
        .ifPresent(roles -> roles.forEach(r -> apps.put(r.getApp().getId(), r.getApp())));
    return apps;
  }

  @Transactional(readOnly = true)
  public boolean isLinked(String userId, String appCode) {
    return appsOf(userId).values().stream().anyMatch(a -> appCode.equals(a.getCode()));
  }
}
