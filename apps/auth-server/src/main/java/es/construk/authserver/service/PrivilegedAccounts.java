package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.AppAdminUserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/** Accounts whose compromise would hand over the platform; weak sign-in methods exclude them. */
@Service
@RequiredArgsConstructor
public class PrivilegedAccounts {
  private final UserRoleRepository roles;
  private final AppAdminUserRepository appAdmins;

  public boolean isPrivileged(String userId) {
    return roles.existsByUserIdAndAppCodeAndRoleName(userId, "GLOBAL", "admin")
        || roles.existsByUserIdAndAppCodeAndRoleName(userId, "GLOBAL", "superadmin")
        || !appAdmins.findAppsManagedByUserId(userId).isEmpty();
  }
}
