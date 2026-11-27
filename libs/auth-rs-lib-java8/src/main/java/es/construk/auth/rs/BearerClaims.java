package es.construk.auth.rs;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Checks shared by both validators, so introspection and local JWT agree on what is valid. */
final class BearerClaims {

  private BearerClaims() {}

  static VerifiedBearer verify(Map<String, Object> claims, BearerSettings settings, Instant now)
      throws InvalidBearerException {
    if (!settings.issuer().equals(string(claims.get("iss")))) {
      throw new InvalidBearerException("Unexpected issuer");
    }
    List<String> audiences = strings(claims.get("aud"));
    if (!audiences.contains(settings.audience())) {
      throw new InvalidBearerException("Token not issued for this audience");
    }
    Duration skew = settings.clockSkew();
    Instant exp = instant(claims.get("exp"));
    if (exp == null || !now.isBefore(exp.plus(skew))) {
      throw new InvalidBearerException("Token expired or without expiry");
    }
    Instant nbf = instant(claims.get("nbf"));
    if (nbf != null && now.plus(skew).isBefore(nbf)) {
      throw new InvalidBearerException("Token not yet valid");
    }
    Instant iat = instant(claims.get("iat"));
    if (iat != null && now.plus(skew).isBefore(iat)) {
      throw new InvalidBearerException("Token issued in the future");
    }
    // DPoP (RFC 9449) is not supported in this Java 8 module: a token bound to a key must not be
    // accepted as a plain bearer token.
    if (claims.get("cnf") != null) {
      throw new InvalidBearerException("DPoP-bound token: not supported by this module");
    }
    String clientId = string(claims.get("client_id"));
    if (clientId == null || clientId.trim().isEmpty()) {
      throw new InvalidBearerException("Token without client_id");
    }
    Set<String> scopes = new LinkedHashSet<>();
    String scope = string(claims.get("scope"));
    if (scope != null) {
      for (String s : scope.trim().split("\\s+")) if (!s.isEmpty()) scopes.add(s);
    }
    Map<String, Object> rest = new LinkedHashMap<>();
    claims.forEach(
        (k, v) -> {
          if (k != null && v != null) rest.put(k, v);
        });
    return new VerifiedBearer(string(claims.get("sub")), clientId, audiences, scopes, exp, rest);
  }

  static String string(Object value) {
    return value instanceof String ? (String) value : null;
  }

  static List<String> strings(Object value) {
    if (value instanceof String) return Compat.list((String) value);
    if (value instanceof Collection<?>) {
      Collection<?> values = (Collection<?>) value;
      return values.stream()
          .filter(String.class::isInstance)
          .map(String.class::cast)
          .collect(java.util.stream.Collectors.toList());
    }
    return Compat.list();
  }

  static Instant instant(Object value) {
    if (value instanceof Instant) return (Instant) value;
    if (value instanceof java.util.Date) return ((java.util.Date) value).toInstant();
    if (value instanceof Number) return Instant.ofEpochSecond(((Number) value).longValue());
    return null;
  }
}
