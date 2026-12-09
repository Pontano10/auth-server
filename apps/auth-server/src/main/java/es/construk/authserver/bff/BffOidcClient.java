package es.construk.authserver.bff;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/** Minimal OIDC client of the BFF over HTTP: discovery, code exchange and ID token checks. */
@Component
public class BffOidcClient {
  static final long CLOCK_SKEW_SECONDS = 60;

  /**
   * Shortest wait between two JWKS downloads triggered by a token that does not verify (P1.5): the
   * back-channel logout endpoint is public, so a stream of forged tokens must not turn into a stream
   * of requests to the OP.
   */
  static final java.time.Duration JWKS_RELOAD_INTERVAL = java.time.Duration.ofSeconds(60);
  private static final Set<JWSAlgorithm> ALGORITHMS =
      Set.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256, JWSAlgorithm.PS256);

  /** OP endpoints from discovery. */
  public record Discovery(
      URI authorization,
      URI token,
      URI jwks,
      URI revocation,
      URI endSession,
      URI userInfo) {}

  /** Successful token response. */
  public record TokenSet(
      String accessToken, long expiresIn, String refreshToken, String idToken,
      Long refreshExpiresIn, Long refreshIdleTimeout) {
    public TokenSet(String accessToken, long expiresIn, String refreshToken, String idToken) {
      this(accessToken, expiresIn, refreshToken, idToken, null, null);
    }
    @Override
    public String toString() {
      return "TokenSet[redacted]";
    }
  }

  /** Any protocol or validation failure; the message is for logs only, never for the browser. */
  public static class OidcException extends Exception {
    public OidcException(String message) {
      super(message);
    }

    public OidcException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  /** The OP rejected the grant (expired, revoked or reused refresh token): end the session. */
  public static class InvalidGrantException extends OidcException {
    public InvalidGrantException(String message) {
      super(message);
    }
  }

  private final BffPortalAdminProperties properties;
  private final BffHttp http;
  private final Clock clock;
  private volatile Discovery discovery;
  private volatile JWKSet jwks;
  private volatile Instant jwksLoadedAt;

  @Autowired
  public BffOidcClient(BffPortalAdminProperties properties, BffHttp http) {
    this(properties, http, Clock.systemUTC());
  }

  BffOidcClient(BffPortalAdminProperties properties, BffHttp http, Clock clock) {
    this.properties = properties;
    this.http = http;
    this.clock = clock;
  }

  public Discovery discovery() throws OidcException {
    Discovery current = discovery;
    if (current != null) return current;
    Map<String, Object> doc =
        json(fetch(URI.create(properties.getIssuer() + "/.well-known/openid-configuration")));
    if (!properties.getIssuer().equals(doc.get("issuer")))
      throw new OidcException("Discovery issuer mismatch");
    current =
        new Discovery(
            endpoint(doc, "authorization_endpoint", true),
            endpoint(doc, "token_endpoint", true),
            endpoint(doc, "jwks_uri", true),
            endpoint(doc, "revocation_endpoint", false),
            endpoint(doc, "end_session_endpoint", false),
            endpoint(doc, "userinfo_endpoint", false));
    discovery = current;
    return current;
  }

  public TokenSet exchangeCode(String code, String codeVerifier) throws OidcException {
    return tokenRequest(
        "grant_type=authorization_code&code="
            + enc(code)
            + "&redirect_uri="
            + enc(properties.redirectUri())
            + "&code_verifier="
            + enc(codeVerifier));
  }

  public TokenSet refresh(String refreshToken) throws OidcException {
    return tokenRequest("grant_type=refresh_token&refresh_token=" + enc(refreshToken));
  }

  /**
   * Display claims from UserInfo (the ID token carries no profile claims). Best effort: any
   * failure, or a response for another subject, yields an empty map and the login continues.
   */
  public Map<String, Object> userInfo(String accessToken, String expectedSub) {
    try {
      URI endpoint = discovery().userInfo();
      if (endpoint == null) return Map.of();
      BffHttp.Response response = http.getWithBearer(backchannelUri(endpoint), accessToken);
      if (response == null || response.status() != 200) return Map.of();
      Map<String, Object> body = json(response.body());
      return expectedSub.equals(body.get("sub")) ? body : Map.of();
    } catch (OidcException | IOException ex) {
      org.slf4j.LoggerFactory.getLogger(BffOidcClient.class)
            .warn("BFF UserInfo request failed ({})", ex.getClass().getSimpleName());
      return Map.of();
    }
  }

  /** RFC 7009 revocation of a refresh token; best effort, failures are only logged. */
  public void revokeRefreshToken(String refreshToken) {
    try {
      URI revocation = discovery().revocation();
      if (revocation == null || refreshToken == null) return;
      http.postForm(
          backchannelUri(revocation),
          basic(),
          "token=" + enc(refreshToken) + "&token_type_hint=refresh_token");
    } catch (OidcException | IOException ex) {
      org.slf4j.LoggerFactory.getLogger(BffOidcClient.class)
            .warn("BFF refresh token revocation failed ({})", ex.getClass().getSimpleName());
    }
  }

  /**
   * Validates an ID token from this BFF's own token response: signature with the issuer JWKS,
   * {@code iss}, {@code aud}/{@code azp}, {@code exp}, {@code iat}, {@code nonce} and {@code sub}.
   */
  public JWTClaimsSet validateIdToken(String idToken, String expectedNonce)
      throws OidcException {
    JWTClaimsSet claims = verifySignature(idToken, false);
    Instant now = clock.instant();
    if (!properties.getIssuer().equals(claims.getIssuer()))
      throw new OidcException("ID token issuer mismatch");
    List<String> audience = claims.getAudience();
    if (audience == null || !audience.contains(properties.getClientId()))
      throw new OidcException("ID token audience mismatch");
    Object azp = claims.getClaim("azp");
    if ((audience.size() > 1 || azp != null) && !properties.getClientId().equals(azp))
      throw new OidcException("ID token azp mismatch");
    if (claims.getExpirationTime() == null
        || !now.isBefore(claims.getExpirationTime().toInstant().plusSeconds(CLOCK_SKEW_SECONDS)))
      throw new OidcException("ID token expired");
    if (claims.getIssueTime() == null
        || claims.getIssueTime().toInstant().isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS)))
      throw new OidcException("ID token issued in the future");
    if (expectedNonce == null || !expectedNonce.equals(claims.getClaim("nonce")))
      throw new OidcException("ID token nonce mismatch");
    if (claims.getSubject() == null || claims.getSubject().isBlank())
      throw new OidcException("ID token without subject");
    return claims;
  }

  /**
   * Validates a Back-Channel Logout token (OIDC BCL 1.0, ADR 0010): {@code typ} logout+jwt,
   * signature, {@code iss}, {@code aud}, {@code iat}, {@code exp}, the logout event, {@code sid}
   * or {@code sub}, a {@code jti} and no {@code nonce}.
   */
  public JWTClaimsSet validateLogoutToken(String logoutToken) throws OidcException {
    JWTClaimsSet claims = verifySignature(logoutToken, true);
    Instant now = clock.instant();
    if (!properties.getIssuer().equals(claims.getIssuer()))
      throw new OidcException("Logout token issuer mismatch");
    if (claims.getAudience() == null || !claims.getAudience().contains(properties.getClientId()))
      throw new OidcException("Logout token audience mismatch");
    if (claims.getIssueTime() == null
        || claims.getIssueTime().toInstant().isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS))
        || claims.getIssueTime().toInstant().isBefore(now.minusSeconds(600)))
      throw new OidcException("Logout token iat out of range");
    if (claims.getExpirationTime() != null
        && !now.isBefore(claims.getExpirationTime().toInstant().plusSeconds(CLOCK_SKEW_SECONDS)))
      throw new OidcException("Logout token expired");
    Object events = claims.getClaim("events");
    if (!(events instanceof Map<?, ?> map)
        || !map.containsKey("http://schemas.openid.net/event/backchannel-logout"))
      throw new OidcException("Logout token without logout event");
    if (claims.getClaim("nonce") != null) throw new OidcException("Logout token with nonce");
    if (claims.getJWTID() == null || claims.getJWTID().isBlank())
      throw new OidcException("Logout token without jti");
    Object sid = claims.getClaim("sid");
    if ((sid == null || "".equals(sid)) && claims.getSubject() == null)
      throw new OidcException("Logout token without sid or sub");
    return claims;
  }

  /** Verifies a JWS with the issuer keys, refreshing the JWKS once for an unknown key. */
  JWTClaimsSet verifySignature(String jwt, boolean logoutToken) throws OidcException {
    try {
      return process(jwt, keys(false), logoutToken);
    } catch (BadJOSEException ex) {
      try {
        return process(jwt, keys(true), logoutToken);
      } catch (BadJOSEException | JOSEException | ParseException retry) {
        throw new OidcException("Invalid signed token", retry);
      }
    } catch (JOSEException | ParseException ex) {
      throw new OidcException("Invalid signed token", ex);
    }
  }

  private static JWTClaimsSet process(String jwt, JWKSet keys, boolean logoutToken)
      throws BadJOSEException, JOSEException, ParseException {
    var processor = new DefaultJWTProcessor<SecurityContext>();
    processor.setJWSKeySelector(
        new JWSVerificationKeySelector<>(ALGORITHMS, new ImmutableJWKSet<>(keys)));
    if (logoutToken)
      processor.setJWSTypeVerifier(
          new com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier<>(
              new com.nimbusds.jose.JOSEObjectType("logout+jwt")));
    // Claims are checked by the callers, which know the expected values.
    processor.setJWTClaimsSetVerifier((claims, context) -> {});
    return processor.process(jwt, null);
  }

  private synchronized JWKSet keys(boolean reload) throws OidcException {
    JWKSet current = jwks;
    if (current != null && !reload) return current;
    Instant now = clock.instant();
    if (current != null
        && jwksLoadedAt != null
        && now.isBefore(jwksLoadedAt.plus(JWKS_RELOAD_INTERVAL))) return current;
    try {
      current = JWKSet.parse(fetch(discovery().jwks()));
    } catch (ParseException ex) {
      throw new OidcException("Invalid JWKS", ex);
    }
    jwks = current;
    jwksLoadedAt = now;
    return current;
  }

  private TokenSet tokenRequest(String form) throws OidcException {
    BffHttp.Response response;
    try {
      response = http.postForm(backchannelUri(discovery().token()), basic(), form);
    } catch (IOException ex) {
      throw new OidcException("Token endpoint unreachable", ex);
    }
    if (response.status() == 400 || response.status() == 401)
      throw new InvalidGrantException("Token endpoint answered " + response.status());
    if (response.status() != 200)
      throw new OidcException("Token endpoint answered " + response.status());
    Map<String, Object> body = json(response.body());
    Object type = body.get("token_type");
    Object access = body.get("access_token");
    Object expires = body.get("expires_in");
    if (!(type instanceof String t) || !"bearer".equalsIgnoreCase(t))
      throw new OidcException("Unexpected token type");
    if (!(access instanceof String a) || a.isBlank() || !(expires instanceof Number e))
      throw new OidcException("Incomplete token response");
    Object refresh = body.get("refresh_token");
    Object id = body.get("id_token");
    Long refreshExpires = sessionLimit(body, "refresh_expires_in");
    Long refreshIdle = sessionLimit(body, "refresh_idle_timeout");
    if ((refreshExpires == null) != (refreshIdle == null)
        || (refreshExpires != null && (!(refresh instanceof String r) || r.isBlank())))
      throw new OidcException("Incomplete refresh session limits");
    return new TokenSet(
        a,
        e.longValue(),
        refresh instanceof String r ? r : null,
        id instanceof String i ? i : null,
        refreshExpires,
        refreshIdle);
  }

  private static Long sessionLimit(Map<String, Object> body, String name) throws OidcException {
    if (!body.containsKey(name)) return null;
    Object value = body.get(name);
    if (!(value instanceof Number n) || n.longValue() < 1 || n.longValue() > 7_776_000
        || n.doubleValue() != n.longValue())
      throw new OidcException("Invalid refresh session limit");
    return n.longValue();
  }

  /** RFC 6749 section 2.3.1: form-encode the credentials before Basic. */
  String basic() {
    String credentials =
        enc(properties.getClientId()) + ":" + enc(properties.getClientSecret());
    return "Basic "
        + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
  }

  private String fetch(URI uri) throws OidcException {
    try {
      BffHttp.Response response = http.get(backchannelUri(uri));
      if (response.status() != 200) throw new OidcException("OP answered " + response.status());
      return response.body();
    } catch (IOException ex) {
      throw new OidcException("OP unreachable", ex);
    }
  }

  /**
   * Uses an optional internal route for server-to-server traffic while retaining the public issuer
   * URLs advertised to browsers and validated from discovery.
   */
  URI backchannelUri(URI publicUri) throws OidcException {
    String origin = properties.getBackchannelOrigin();
    if (origin == null || origin.isBlank()) return publicUri;
    URI issuer = URI.create(properties.getIssuer());
    if (!issuer.getScheme().equals(publicUri.getScheme())
        || !issuer.getRawAuthority().equals(publicUri.getRawAuthority()))
      throw new OidcException("OP endpoint outside the issuer");
    StringBuilder uri = new StringBuilder(origin).append(publicUri.getRawPath());
    if (publicUri.getRawQuery() != null) uri.append('?').append(publicUri.getRawQuery());
    if (publicUri.getRawFragment() != null) uri.append('#').append(publicUri.getRawFragment());
    return URI.create(uri.toString());
  }

  private static Map<String, Object> json(String body) throws OidcException {
    try {
      return JSONObjectUtils.parse(body);
    } catch (ParseException ex) {
      throw new OidcException("Invalid JSON from the OP", ex);
    }
  }

  private URI endpoint(Map<String, Object> doc, String name, boolean required)
      throws OidcException {
    Object value = doc.get(name);
    if (value == null && !required) return null;
    if (!(value instanceof String s)) throw new OidcException("Discovery without " + name);
    URI uri = URI.create(s);
    URI issuer = URI.create(properties.getIssuer());
    if (!issuer.getScheme().equals(uri.getScheme())
        || !issuer.getRawAuthority().equals(uri.getRawAuthority()))
      throw new OidcException("Discovery endpoint outside the issuer: " + name);
    return uri;
  }

  static String enc(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
