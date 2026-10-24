package es.construk.authserver.config;

import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.service.ClientAuthenticationService;
import java.util.List;
import lombok.AllArgsConstructor;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/** Adapts the shared client-authentication rules to the Basic-only internal APIs. */
@AllArgsConstructor
public class ClientAuthenticationProvider implements AuthenticationProvider {
  private final ClientAuthenticationService clients;

  @Override
  public Authentication authenticate(Authentication auth) {
    String clientId = auth.getName();
    String secret = String.valueOf(auth.getCredentials());
    try {
      clients.authenticateBasicCredentials(clientId, secret);
    } catch (OAuthClientAuthException ex) {
      throw new BadCredentialsException("invalid_client", ex);
    }
    return new UsernamePasswordAuthenticationToken(
        clientId, null, List.of(new SimpleGrantedAuthority("CLIENT:" + clientId)));
  }

  @Override
  public boolean supports(Class<?> type) {
    return UsernamePasswordAuthenticationToken.class.isAssignableFrom(type);
  }
}
