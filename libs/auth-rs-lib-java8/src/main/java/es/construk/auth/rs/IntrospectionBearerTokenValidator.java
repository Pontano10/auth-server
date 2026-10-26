package es.construk.auth.rs;

import java.time.Clock;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

/**
 * {@link BearerMode#INTROSPECTION}: asks Auth Server (RFC 7662) about each token, authenticated as
 * the confidential client of the audience. Auth Server only activates access tokens, so refresh and
 * ID tokens come back inactive. The answer must also name this issuer and audience.
 *
 * <p>With {@code introspection-cache-ttl} above zero, an active result is reused until that TTL or
 * the token expiry, whichever comes first; that TTL is the maximum delay before a revocation or a
 * role change is seen. Inactive results and failures are never cached. Keys are SHA-256 digests, so
 * raw tokens are not kept, and the cache is bounded by {@code introspection-cache-max-entries}.
 */
public class IntrospectionBearerTokenValidator implements BearerTokenValidator {

  private static final ParameterizedTypeReference<Map<String, Object>> JSON =
      new ParameterizedTypeReference<Map<String, Object>>() {};

  private final BearerSettings settings;
  private final RestTemplate authRestTemplate;
  private final Clock clock;

  @lombok.Value
  @lombok.experimental.Accessors(fluent = true)
  private static class Cached {
    VerifiedBearer bearer;
    java.time.Instant until;
  }

  private final java.util.concurrent.ConcurrentHashMap<String, Cached> cache =
      new java.util.concurrent.ConcurrentHashMap<>();

  /**
   * @param settings resolved settings in {@link BearerMode#INTROSPECTION}
   * @param authRestTemplate client from {@link AuthRsConfiguration}: Basic credentials, finite
   *     timeouts and no redirects
   */
  public IntrospectionBearerTokenValidator(BearerSettings settings, RestTemplate authRestTemplate) {
    this(settings, authRestTemplate, Clock.systemUTC());
  }

  IntrospectionBearerTokenValidator(
      BearerSettings settings, RestTemplate authRestTemplate, Clock clock) {
    if (settings == null || settings.mode() != BearerMode.INTROSPECTION) {
      throw new IllegalArgumentException("Introspection settings required");
    }
    this.settings = settings;
    this.authRestTemplate = authRestTemplate;
    this.clock = clock;
  }

  @Override
  public VerifiedBearer validate(String token) throws InvalidBearerException {
    if (token == null || token.trim().isEmpty()) throw new InvalidBearerException("Missing bearer");
    lombok.val now = clock.instant();
    boolean caching = !settings.introspectionCacheTtl().isZero();
    String key = caching ? digest(token) : null;
    if (caching) {
      Cached hit = cache.get(key);
      if (hit != null) {
        if (now.isBefore(hit.until())) return hit.bearer();
        cache.remove(key, hit);
      }
    }
    lombok.val form = new LinkedMultiValueMap<String, String>();
    form.add("token", token);
    form.add("token_type_hint", "access_token");
    lombok.val headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    Map<String, Object> body;
    try {
      lombok.val response =
          authRestTemplate.exchange(
              settings.introspectionUri(), HttpMethod.POST, new HttpEntity<>(form, headers), JSON);
      if (!response.getStatusCode().is2xxSuccessful()) {
        throw new InvalidBearerException("Introspection failed");
      }
      body = response.getBody();
    } catch (RestClientException ex) {
      // Fail closed: an unreachable OP never turns into an accepted token.
      throw new InvalidBearerException("Introspection unavailable", ex);
    }
    if (body == null || !Boolean.TRUE.equals(body.get("active"))) {
      throw new InvalidBearerException("Token not active");
    }
    VerifiedBearer verified = BearerClaims.verify(body, settings, now);
    if (caching) store(key, verified, now);
    return verified;
  }

  /** Number of cached active results, for metrics. */
  public int cacheSize() {
    return cache.size();
  }

  private void store(String key, VerifiedBearer verified, java.time.Instant now) {
    java.time.Instant until = now.plus(settings.introspectionCacheTtl());
    if (verified.expiresAt().isBefore(until)) until = verified.expiresAt();
    if (cache.size() >= settings.introspectionCacheMaxEntries()) {
      cache.values().removeIf(c -> !now.isBefore(c.until()));
      if (cache.size() >= settings.introspectionCacheMaxEntries()) return;
    }
    cache.put(key, new Cached(verified, until));
  }

  private static String digest(String token) {
    try {
      byte[] hash =
          java.security.MessageDigest.getInstance("SHA-256")
              .digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
      return Compat.hex(hash);
    } catch (java.security.NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }
}
