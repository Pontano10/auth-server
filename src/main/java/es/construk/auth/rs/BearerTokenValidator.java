package es.construk.auth.rs;

/**
 * First step of the integration contract: decides whether a bearer is a valid access token for
 * this resource server. It must reject ID tokens, refresh tokens, other audiences, unexpected
 * algorithms and expired or inactive tokens. It never grants permissions.
 */
@FunctionalInterface
public interface BearerTokenValidator {

  /**
   * @param token raw bearer value, without the {@code Bearer } prefix
   * @return the verified bearer
   * @throws InvalidBearerException if the token is not acceptable; callers answer 401
   */
  VerifiedBearer validate(String token) throws InvalidBearerException;
}
