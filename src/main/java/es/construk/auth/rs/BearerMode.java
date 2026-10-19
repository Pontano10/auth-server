package es.construk.auth.rs;

/**
 * How the resource server validates bearer tokens issued by Auth Server.
 *
 * <ul>
 *   <li>{@link #NONE}: the library does not validate bearers; the application configures its own
 *       authentication and checks its audience (0.1.x behaviour).
 *   <li>{@link #INTROSPECTION}: asks Auth Server per token; accepts opaque and JWT access tokens
 *       and sees revocation immediately.
 *   <li>{@link #JWT}: validates locally against the issuer JWKS; accepts only the configured
 *       {@code at+jwt} profile, so opaque, ID and refresh tokens are rejected.
 * </ul>
 */
public enum BearerMode {
  NONE,
  INTROSPECTION,
  JWT
}
