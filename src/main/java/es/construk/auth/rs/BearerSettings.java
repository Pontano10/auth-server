package es.construk.auth.rs;

import java.net.URI;
import java.time.Duration;
import java.util.List;

/**
 * Validated, immutable bearer configuration. Built only through {@link
 * AuthProperties#resolveBearer()}, so a resource server cannot start with an incomplete profile.
 *
 * @param mode validation mode
 * @param issuer exact expected {@code iss}
 * @param audience audience this resource server requires in {@code aud}
 * @param introspectionUri introspection endpoint; only for {@link BearerMode#INTROSPECTION}
 * @param jwksUri JWKS location, or {@code null} to take {@code jwks_uri} from discovery; only for
 *     {@link BearerMode#JWT}
 * @param jwtAlgorithms accepted asymmetric JWS algorithms; only for {@link BearerMode#JWT}
 * @param jwtType required JOSE {@code typ}; only for {@link BearerMode#JWT}
 * @param clockSkew tolerance applied to {@code exp}, {@code nbf} and {@code iat}
 */
public record BearerSettings(
    BearerMode mode,
    String issuer,
    String audience,
    URI introspectionUri,
    URI jwksUri,
    List<String> jwtAlgorithms,
    String jwtType,
    Duration clockSkew) {

  /** JOSE type of Auth Server JWT access tokens (RFC 9068). */
  public static final String ACCESS_TOKEN_JWT_TYPE = "at+jwt";

  public BearerSettings {
    jwtAlgorithms = jwtAlgorithms == null ? List.of() : List.copyOf(jwtAlgorithms);
  }
}
