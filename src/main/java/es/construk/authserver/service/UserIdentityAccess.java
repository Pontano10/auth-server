package es.construk.authserver.service;

import es.construk.authserver.config.SecurityUser;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.stereotype.Service;

/** Resolves externally scoped OIDC subjects before authorizing OP-owned user resources. */
@Service("userIdentityAccess")
@RequiredArgsConstructor
public class UserIdentityAccess {
  private final PairwiseSubjectService pairwiseSubjects;

  public boolean isOwner(Authentication authentication, String requestedUserId) {
    if (authentication == null || !authentication.isAuthenticated() || requestedUserId == null)
      return false;
    Object principal = authentication.getPrincipal();
    if (principal instanceof SecurityUser user)
      return requestedUserId.equals(user.getUserId());
    if (!(principal instanceof OAuth2AuthenticatedPrincipal oauth)) return false;
    Object clientId = oauth.getAttribute("client_id");
    Object subject = oauth.getAttribute("sub");
    if (!(clientId instanceof String client) || !(subject instanceof String sub)) return false;
    return requestedUserId.equals(pairwiseSubjects.internalUserId(client, sub));
  }
}
