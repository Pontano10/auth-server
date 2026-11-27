package es.construk.auth.rs;

import java.util.List;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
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
 * The resulting authentication has the {@link VerifiedBearer} as principal and the authorities
 * from {@link AuthorityResolver}; endpoint policies then decide per route.
 *
 * <p>DPoP (RFC 9449): a token bound to a key ({@code cnf.jkt}) is accepted only with
 * {@code Authorization: DPoP} and a valid proof of that key for this request; it is never accepted
 * as a plain bearer. To receive such tokens, also install {@link DpopBearerTokenResolver}:
 *
 * <pre>{@code
 * http.oauth2ResourceServer(o -> o
 *     .bearerTokenResolver(new DpopBearerTokenResolver())
 *     .authenticationManagerResolver(req -> bearerManager));
 * }</pre>
 */
public class BearerAuthenticationManager implements AuthenticationManager {

  private final BearerTokenValidator validator;
  private final BearerSettings settings;

  public BearerAuthenticationManager(BearerTokenValidator validator, BearerSettings settings) {
    this.validator = validator;
    this.settings = settings;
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
    DpopCheck.require(verified, bearer.getToken());
    List<GrantedAuthority> authorities = AuthorityResolver.resolve(verified, settings);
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
