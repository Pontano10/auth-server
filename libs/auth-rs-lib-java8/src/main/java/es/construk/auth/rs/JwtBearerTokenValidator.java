package es.construk.auth.rs;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import java.net.URI;
import java.time.Clock;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestOperations;

/**
 * {@link BearerMode#JWT}: verifies signature, {@code typ=at+jwt} and algorithm with Nimbus, then
 * the same issuer, audience, time and client checks as introspection. Opaque tokens, ID tokens
 * ({@code typ=JWT}), HMAC and {@code alg=none} are rejected. Revocation is only seen at expiry.
 */
public class JwtBearerTokenValidator implements BearerTokenValidator {

  private final BearerSettings settings;
  private final JwtDecoder decoder;
  private final Clock clock;

  JwtBearerTokenValidator(BearerSettings settings, JwtDecoder decoder, Clock clock) {
    if (settings == null || settings.mode() != BearerMode.JWT) {
      throw new IllegalArgumentException("JWT settings required");
    }
    this.settings = settings;
    this.decoder = decoder;
    this.clock = clock;
  }

  /**
   * Builds the validator, taking {@code jwks_uri} from discovery when it is not configured. The
   * discovered URI must be on the issuer origin, like a configured one.
   *
   * @param settings resolved settings in {@link BearerMode#JWT}
   * @param rest client without credentials, finite timeouts and no redirects
   */
  public static JwtBearerTokenValidator create(BearerSettings settings, RestOperations rest) {
    if (settings == null || settings.mode() != BearerMode.JWT) {
      throw new IllegalArgumentException("JWT settings required");
    }
    URI jwks = settings.jwksUri() != null ? settings.jwksUri() : discoverJwks(settings, rest);
    lombok.val builder = NimbusJwtDecoder.withJwkSetUri(jwks.toString()).restOperations(rest);
    for (String alg : settings.jwtAlgorithms()) {
      builder.jwsAlgorithm(SignatureAlgorithm.from(alg));
    }
    builder.jwtProcessorCustomizer(
        p ->
            p.setJWSTypeVerifier(
                new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType(settings.jwtType()))));
    NimbusJwtDecoder decoder = builder.build();
    // Claims are checked by BearerClaims so both modes share one definition of validity.
    decoder.setJwtValidator(
        jwt -> org.springframework.security.oauth2.core.OAuth2TokenValidatorResult.success());
    return new JwtBearerTokenValidator(settings, decoder, Clock.systemUTC());
  }

  static URI discoverJwks(BearerSettings settings, RestOperations rest) {
    Map<String, Object> doc;
    try {
      doc =
          rest.exchange(
                  settings.issuer() + "/.well-known/openid-configuration",
                  org.springframework.http.HttpMethod.GET,
                  null,
                  new ParameterizedTypeReference<Map<String, Object>>() {})
              .getBody();
    } catch (RestClientException ex) {
      throw new IllegalStateException("Issuer discovery unavailable", ex);
    }
    if (doc == null || !settings.issuer().equals(doc.get("issuer"))) {
      throw new IllegalStateException("Discovery document does not match the issuer");
    }
    if (!(doc.get("jwks_uri") instanceof String)) {
      throw new IllegalStateException("Discovery document without jwks_uri");
    }
    URI uri = URI.create((String) doc.get("jwks_uri"));
    URI iss = URI.create(settings.issuer());
    if (!iss.getScheme().equalsIgnoreCase(uri.getScheme())
        || uri.getHost() == null
        || !iss.getHost().equalsIgnoreCase(uri.getHost())
        || iss.getPort() != uri.getPort()) {
      throw new IllegalStateException("jwks_uri must be on the issuer origin");
    }
    return uri;
  }

  @Override
  public VerifiedBearer validate(String token) throws InvalidBearerException {
    if (token == null || token.trim().isEmpty()) throw new InvalidBearerException("Missing bearer");
    Jwt jwt;
    try {
      jwt = decoder.decode(token);
    } catch (JwtException ex) {
      throw new InvalidBearerException("Invalid JWT access token", ex);
    }
    return BearerClaims.verify(jwt.getClaims(), settings, clock.instant());
  }
}
