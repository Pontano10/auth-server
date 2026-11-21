package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.ClientRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service("provisioningAccess")
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class ProvisioningAccessService {
  private final ClientRepository clientRepository;
  private final es.construk.authserver.config.OidcProperties oidcProperties;

  public boolean canAccessApp(Authentication authentication, String appCode) {
    if (authentication == null || !authentication.isAuthenticated()) return false;
    // Bearer tokens on /provision are machine tokens, judged by MachineAccessService. The superadmin
    // shortcut is for Basic clients only: a person's token never grants provisioning here.
    if (authentication
        instanceof org.springframework.security.oauth2.server.resource.authentication
            .BearerTokenAuthentication) return false;
    if (authentication.getAuthorities().stream()
        .anyMatch(a -> "ROLE_GLOBAL_superadmin".equals(a.getAuthority()))) return true;
    if ("GLOBAL".equals(appCode)
        || !authentication.getAuthorities().stream()
            .anyMatch(
                a ->
                    oidcProperties.getProvisioningClients().contains(authentication.getName())
                        && ("CLIENT:" + authentication.getName()).equals(a.getAuthority())))
      return false;
    return clientRepository
        .findById(authentication.getName())
        .map(c -> c.getApp() != null && appCode.equals(c.getApp().getCode()))
        .orElse(false);
  }
}
