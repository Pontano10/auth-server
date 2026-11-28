package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.jpa.repository.ClientRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * API de cuenta (P2.27): la aplicación actúa en nombre de la persona con el token de esa persona.
 * Se exige audiencia {@code <account-audience>:<APP>} de la aplicación del cliente, scope
 * {@code account} y un sujeto que sea una persona (no un token {@code client_credentials}). La
 * persona solo ve y cambia lo suyo: el identificador sale del token, nunca de la URL.
 */
@Service("accountAccess")
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class AccountAccessService {
  public static final String SCOPE = "account";

  private final ClientRepository clients;
  private final OidcProperties oidc;
  private final PairwiseSubjectService pairwiseSubjects;

  public boolean can(Authentication authentication) {
    return userId(authentication) != null;
  }

  /** Identificador interno de la persona del token, o {@code null} si el token no sirve aquí. */
  public String userId(Authentication authentication) {
    if (!(authentication instanceof BearerTokenAuthentication bearer)
        || !bearer.isAuthenticated()
        || !(bearer.getPrincipal() instanceof OAuth2AuthenticatedPrincipal p)) return null;
    if (bearer.getAuthorities().stream().noneMatch(a -> ("SCOPE_" + SCOPE).equals(a.getAuthority())))
      return null;
    String clientId = p.getAttribute("client_id");
    String subject = p.getAttribute("sub");
    Object aud = p.getAttribute("aud");
    if (clientId == null || subject == null || subject.equals(clientId) || !(aud instanceof String a))
      return null;
    String prefix = oidc.getAccountAudience() + ":";
    if (!a.startsWith(prefix)) return null;
    String appCode = a.substring(prefix.length());
    if (!belongsToApp(clientId, appCode)) return null;
    return pairwiseSubjects.internalUserId(clientId, subject);
  }

  /** El cliente pertenece a la aplicación indicada. */
  public boolean belongsToApp(String clientId, String appCode) {
    return clientId != null
        && clients
            .findById(clientId)
            .map(c -> c.getApp() != null && c.getApp().getCode().equals(appCode))
            .orElse(false);
  }

  /** Código de la aplicación del token (ya validado por {@link #userId}). */
  public String appCode(Authentication authentication) {
    var p = (OAuth2AuthenticatedPrincipal) authentication.getPrincipal();
    return ((String) p.getAttribute("aud")).substring(oidc.getAccountAudience().length() + 1);
  }
}
