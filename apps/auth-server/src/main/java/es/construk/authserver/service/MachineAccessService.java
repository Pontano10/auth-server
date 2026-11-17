package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.jpa.repository.ClientRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Autoriza a un cliente de máquina con token {@code client_credentials} (P2.15): audiencia
 * dedicada de su aplicación ({@code <machine-audience>:<appCode>}), scope de la operación y aplicación propia del cliente. Nada de roles personales.
 */
@Service("machineAccess")
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class MachineAccessService {
  private final ClientRepository clients;
  private final OidcProperties oidc;

  public boolean can(Authentication authentication, String appCode, String scope) {
    if (!(authentication instanceof BearerTokenAuthentication bearer)
        || !bearer.isAuthenticated()
        || appCode == null
        || "GLOBAL".equals(appCode)) return false;
    var principal = bearer.getPrincipal();
    if (!(principal instanceof org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal p))
      return false;
    String clientId = p.getAttribute("client_id");
    if (clientId == null
        || !clientId.equals(p.getName())
        || !(oidc.getMachineAudience() + ":" + appCode).equals(p.getAttribute("aud"))
        || bearer.getAuthorities().stream().noneMatch(a -> ("SCOPE_" + scope).equals(a.getAuthority())))
      return false;
    return clients
        .findById(clientId)
        .map(c -> c.getApp() != null && appCode.equals(c.getApp().getCode()))
        .orElse(false);
  }
}
