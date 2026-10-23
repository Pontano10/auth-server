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
    String clientId = string(claims.get("client_id"));
    if (clientId == null || clientId.isBlank()) {
      throw new InvalidBearerException("Token without client_id");
    }
    Set<String> scopes = new LinkedHashSet<>();
    String scope = string(claims.get("scope"));
    if (scope != null) {
      for (String s : scope.trim().split("\\s+")) if (!s.isEmpty()) scopes.add(s);
    }
    Map<String, Object> rest = new LinkedHashMap<>();
    claims.forEach((k, v) -> { if (k != null && v != null) rest.put(k, v); });
    return new VerifiedBearer(
        string(claims.get("sub")), clientId, audiences, scopes, exp, rest);
  }

  static String string(Object value) {
    return value instanceof String s ? s : null;
  }

  static List<String> strings(Object value) {
    if (value instanceof String s) return List.of(s);
    if (value instanceof Collection<?> values) {
      return values.stream().filter(String.class::isInstance).map(String.class::cast).toList();
    }
    return List.of();
  }

  static Instant instant(Object value) {
    if (value instanceof Instant i) return i;
    if (value instanceof java.util.Date d) return d.toInstant();
    if (value instanceof Number n) return Instant.ofEpochSecond(n.longValue());
    return null;
  }
}
