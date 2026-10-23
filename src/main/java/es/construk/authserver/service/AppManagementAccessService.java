package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.AppAdminUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AppManagementAccessService {

  private final AppAdminUserRepository appAdminUserRepository;
  private final PairwiseSubjectService pairwiseSubjects;

  public void requireCanManageApp(String appCode) {
    Authentication auth = SecurityContextHolder.getContext().getAuthentication();
    if (auth == null) {
      throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "No autenticado");
    }
    if (hasAuthority(auth, "ROLE_GLOBAL_superadmin")) {
      return;
    }
    if ("GLOBAL".equals(appCode))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "GLOBAL requiere superadmin");
    if (!hasAuthority(auth, "ROLE_GLOBAL_admin")) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No autorizado");
    }
    String userId = currentUserId(auth);
    if (userId == null || userId.isBlank()) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No autorizado");
    }
    if (!appAdminUserRepository.existsByApp_CodeAndUser_UserId(appCode, userId)) {
      throw new ResponseStatusException(
          HttpStatus.FORBIDDEN, "No tienes permisos para gestionar esta app");
    }
  }

  public boolean isSuperadmin(Authentication auth) {
    return hasAuthority(auth, "ROLE_GLOBAL_superadmin");
  }

  public boolean isAdmin(Authentication auth) {
    return hasAuthority(auth, "ROLE_GLOBAL_admin");
  }

  public String currentUserId(Authentication auth) {
    if (auth == null) return null;
    Object principal = auth.getPrincipal();
    if (principal instanceof es.construk.authserver.config.SecurityUser user)
      return user.getUserId();
    if (principal instanceof OAuth2AuthenticatedPrincipal p) {
      Object sub = p.getAttribute("sub");
      Object clientId = p.getAttribute("client_id");
      if (sub instanceof String s && !s.isBlank() && clientId instanceof String client) {
        String userId = pairwiseSubjects.internalUserId(client, s);
        return userId == null || userId.isBlank() ? null : userId;
      }
      return null;
    }
    return auth.getName();
  }

  private static boolean hasAuthority(Authentication auth, String authority) {
    if (auth == null) return false;
    for (GrantedAuthority ga : auth.getAuthorities()) {
      if (authority.equals(ga.getAuthority())) return true;
    }
    return false;
  }
}
