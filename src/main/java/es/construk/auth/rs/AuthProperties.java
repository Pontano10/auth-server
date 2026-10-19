package es.construk.auth.rs;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Setter
@Getter
@ConfigurationProperties(prefix = "auth.server")
public class AuthProperties {

  /**
   * Issuer base URL, normalmente igual a "issuer" del discovery. Ej: https://auth.local/auth-server
   */
  private String issuer;

  private String clientId;
  private String clientSecret;

  /** Audience de este Resource Server: valor en la tabla oidc_aud.aud Ej: "test-api" */
  private String audience;

  /**
   * Path relativo al issuer para las políticas. Por defecto:
   * /audiences/{audience}/endpoint-policies
   */
  private String policyRelativePath = "/audiences/{audience}/endpoint-policies";

  private Duration connectTimeout = Duration.ofSeconds(2);
  private Duration readTimeout = Duration.ofSeconds(5);
  private boolean failClosed = true;
  private boolean useLastKnownGoodOnError = true;
  private Duration policyCacheTtl = Duration.ofMinutes(5);

  private List<String> allowedOrigins = List.of();

  /** Bearer validation profile; see {@link #resolveBearer()}. */
  private Bearer bearer = new Bearer();

  /** {@code auth.server.bearer.*}: raw values, validated by {@link #resolveBearer()}. */
  @Setter
  @Getter
  public static class Bearer {
    private BearerMode mode = BearerMode.NONE;

    /** Required {@code aud}; defaults to {@code auth.server.audience}. */
    private String audience;

    /** Defaults to {@code {issuer}/introspect}. */
    private String introspectionUri;

    /** Defaults to {@code jwks_uri} from the issuer discovery document. */
    private String jwksUri;

    private List<String> jwtAlgorithms = List.of("RS256", "ES256", "PS256");
    private Duration clockSkew = Duration.ofSeconds(60);
  }

  static final Set<String> ASYMMETRIC_ALGORITHMS =
      Set.of(
          "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
          "EdDSA");
  static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(5);

  /**
   * Validates the bearer profile. Introspection needs the confidential client; local JWT accepts
   * only asymmetric algorithms and the {@code at+jwt} type. Endpoints must be HTTPS (HTTP only on
   * loopback) on the issuer's origin, so tokens and credentials stay with Auth Server.
   *
   * @throws IllegalStateException when the configuration is incomplete or unsafe
   */
  public BearerSettings resolveBearer() {
    Bearer b = bearer == null ? new Bearer() : bearer;
    BearerMode mode = b.getMode() == null ? BearerMode.NONE : b.getMode();
    if (mode == BearerMode.NONE) {
      return new BearerSettings(BearerMode.NONE, null, null, null, null, List.of(), null, null);
    }
    if (isBlank(issuer)) throw new IllegalStateException("auth.server.issuer must be configured");
    String iss = issuer.trim();
    // Auth Server publishes its issuer without a trailing slash; compare tokens to that form.
    while (iss.endsWith("/")) iss = iss.substring(0, iss.length() - 1);
    URI issuerUri = requireSafeUri(iss, "auth.server.issuer");
    String aud = isBlank(b.getAudience()) ? audience : b.getAudience();
    if (isBlank(aud)) {
      throw new IllegalStateException(
          "auth.server.bearer.audience (or auth.server.audience) must be configured");
    }
    Duration skew = b.getClockSkew() == null ? Duration.ofSeconds(60) : b.getClockSkew();
    if (skew.isNegative() || skew.compareTo(MAX_CLOCK_SKEW) > 0) {
      throw new IllegalStateException("auth.server.bearer.clock-skew must be between 0 and 5m");
    }
    String base = iss;
    if (mode == BearerMode.INTROSPECTION) {
      if (isBlank(clientId) || isBlank(clientSecret)) {
        throw new IllegalStateException(
            "auth.server.client-id and auth.server.client-secret are required for introspection");
      }
      String raw = isBlank(b.getIntrospectionUri()) ? base + "/introspect" : b.getIntrospectionUri();
      URI uri = sameOrigin(issuerUri, raw.trim(), "auth.server.bearer.introspection-uri");
      return new BearerSettings(mode, iss, aud.trim(), uri, null, List.of(), null, skew);
    }
    List<String> algs = b.getJwtAlgorithms() == null ? List.of() : b.getJwtAlgorithms();
    List<String> normalized = algs.stream().map(a -> a == null ? "" : a.trim()).distinct().toList();
    if (normalized.isEmpty() || !ASYMMETRIC_ALGORITHMS.containsAll(normalized)) {
      throw new IllegalStateException(
          "auth.server.bearer.jwt-algorithms must list asymmetric JWS algorithms only");
    }
    URI jwks =
        isBlank(b.getJwksUri())
            ? null
            : sameOrigin(issuerUri, b.getJwksUri().trim(), "auth.server.bearer.jwks-uri");
    return new BearerSettings(
        mode,
        iss,
        aud.trim(),
        null,
        jwks,
        normalized,
        BearerSettings.ACCESS_TOKEN_JWT_TYPE,
        skew);
  }

  public String buildPolicyUrl() {
    if (isBlank(issuer) || isBlank(audience)) {
      throw new IllegalStateException(
          "auth.server.issuer and auth.server.audience must be configured");
    }
    String normalizedIssuer = issuer.trim();
    requireSafeUri(normalizedIssuer, "auth.server.issuer");
    String normalizedAudience = audience.trim();
    String base =
        normalizedIssuer.endsWith("/")
            ? normalizedIssuer.substring(0, normalizedIssuer.length() - 1)
            : normalizedIssuer;

    String relativePath =
        isBlank(policyRelativePath)
            ? "/audiences/{audience}/endpoint-policies"
            : policyRelativePath;
    String encodedAudience =
        java.net.URLEncoder.encode(normalizedAudience, StandardCharsets.UTF_8).replace("+", "%20");
    String path = relativePath.replace("{audience}", encodedAudience);
    if (path.contains("..") || path.contains("?") || path.contains("#") || path.startsWith("//")) {
      throw new IllegalStateException("Invalid endpoint policy path");
    }
    if (!path.startsWith("/")) {
      path = "/" + path;
    }
    return base + path;
  }

  private static URI sameOrigin(URI issuerUri, String value, String name) {
    URI uri = requireSafeUri(value, name);
    if (!uri.getScheme().equalsIgnoreCase(issuerUri.getScheme())
        || !uri.getHost().equalsIgnoreCase(issuerUri.getHost())
        || uri.getPort() != issuerUri.getPort()) {
      throw new IllegalStateException(name + " must be on the issuer origin");
    }
    return uri;
  }

  private static URI requireSafeUri(String value, String name) {
    URI uri;
    try {
      uri = URI.create(value);
    } catch (IllegalArgumentException ex) {
      throw new IllegalStateException(name + " is not a valid URI", ex);
    }
    boolean https = "https".equalsIgnoreCase(uri.getScheme());
    boolean loopbackHttp =
        "http".equalsIgnoreCase(uri.getScheme())
            && uri.getHost() != null
            && List.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost());
    if ((!https && !loopbackHttp)
        || uri.getHost() == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null) {
      throw new IllegalStateException(
          name
              + " must be HTTPS (HTTP only for loopback), without credentials, query or"
              + " fragment");
    }
    return uri;
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
