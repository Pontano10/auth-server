package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Extensions add claims; identity, protocol and authentication evidence belong to the issuer. */
final class AccessTokenClaims {
  private static final Set<String> PROTECTED =
      Set.of(
          "iss",
          "sub",
          "aud",
          "exp",
          "iat",
          "nbf",
          "jti",
          "client_id",
          "scope",
          "cnf",
          "auth_time",
          "amr",
          "acr",
          "sid",
          "email_verified");

  private AccessTokenClaims() {}

  static Map<String, Object> merge(
      List<AccessTokenClaimsCustomizer> customizers,
      Client client,
      String subject,
      String scope,
      String audience) {
    Map<String, Object> result = new LinkedHashMap<>();
    for (var customizer : customizers) {
      var claims = customizer.claims(client, subject, scope, audience);
      if (claims == null) throw new IllegalStateException("Access token customizer returned null");
      for (var entry : claims.entrySet()) {
        String name = entry.getKey();
        if (name == null
            || name.isBlank()
            || entry.getValue() == null
            || PROTECTED.contains(name)
            || result.containsKey(name))
          throw new IllegalStateException(
              "Access token customizer returned an invalid, protected or duplicate claim");
        result.put(name, entry.getValue());
      }
    }
    return result;
  }
}
