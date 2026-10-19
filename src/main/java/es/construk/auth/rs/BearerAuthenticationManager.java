package es.construk.auth.rs;

import java.util.List;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.resource.BearerTokenError;
import org.springframework.security.oauth2.server.resource.BearerTokenErrors;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

/**
 * Plugs a {@link BearerTokenValidator} into Spring Security's resource server support:
 *
 * <pre>{@code
 * http.oauth2ResourceServer(o -> o.authenticationManagerResolver(req -> bearerManager));
 * }</pre>
 *
 * The resulting authentication has the {@link VerifiedBearer} as principal. Its authorities are
 * the string values of the token's {@code authorities} claim, as issued by Auth Server; endpoint
 * policies then decide per route.
 */
public class BearerAuthenticationManager implements AuthenticationManager {

  private final BearerTokenValidator validator;

  public BearerAuthenticationManager(BearerTokenValidator validator) {
    this.validator = validator;
  }

  @Override
  public Authentication authenticate(Authentication authentication) {
    if (!(authentication instanceof BearerTokenAuthenticationToken bearer)) return null;
    VerifiedBearer verified;
    try {
      verified = validator.validate(bearer.getToken());
    } catch (InvalidBearerException ex) {
      BearerTokenError error = BearerTokenErrors.invalidToken("Invalid bearer token");
      throw new OAuth2AuthenticationException((OAuth2Error) error, error.getDescription(), ex);
    }
    List<GrantedAuthority> authorities =
        BearerClaims.strings(verified.claims().get("authorities")).stream()
            .filter(a -> !a.isBlank())
            .distinct()
            .<GrantedAuthority>map(SimpleGrantedAuthority::new)
            .toList();
    return new VerifiedBearerAuthentication(verified, bearer.getToken(), authorities);
  }

  /** Authenticated bearer; the raw token is kept only as credentials for the request. */
  public static final class VerifiedBearerAuthentication extends AbstractAuthenticationToken {
    private final VerifiedBearer bearer;
    private final transient String token;

    VerifiedBearerAuthentication(
        VerifiedBearer bearer, String token, List<GrantedAuthority> authorities) {
      super(authorities);
      this.bearer = bearer;
      this.token = token;
      setAuthenticated(true);
    }

    @Override
    public VerifiedBearer getPrincipal() {
      return bearer;
    }

    @Override
    public String getCredentials() {
      return token;
    }

    @Override
    public String getName() {
      return bearer.subject() != null ? bearer.subject() : bearer.clientId();
    }
  }
}
