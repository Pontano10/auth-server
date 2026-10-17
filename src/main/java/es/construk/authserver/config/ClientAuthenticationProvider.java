package es.construk.authserver.config;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import java.util.List;
import lombok.AllArgsConstructor;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;

@AllArgsConstructor
public class ClientAuthenticationProvider implements AuthenticationProvider {
  private final ClientRepository repo;
  private final PasswordEncoder encoder;

  @Override
  public Authentication authenticate(Authentication auth) {
    String clientId = auth.getName();
    String secret = String.valueOf(auth.getCredentials());
    Client c =
        repo.findById(clientId).orElseThrow(() -> new BadCredentialsException("invalid_client"));
    if (!c.isConfidential()
        || secret.isBlank()
        || secret.length() > 256
        || c.getClientSecretHash() == null
        || !encoder.matches(secret, c.getClientSecretHash())) {
      throw new BadCredentialsException("invalid_client");
    }
    return new UsernamePasswordAuthenticationToken(
        clientId, null, List.of(new SimpleGrantedAuthority("CLIENT:" + clientId)));
  }

  @Override
  public boolean supports(Class<?> type) {
    return UsernamePasswordAuthenticationToken.class.isAssignableFrom(type);
  }
}
