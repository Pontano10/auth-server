package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.util.OidcClaimsRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Scope-controlled identity claims shared by UserInfo and token introspection. */
public final class IdentityClaims {
  private IdentityClaims() {}

  public static Map<String, Object> forUser(User user, List<String> scopes) {
    return forUser(user, scopes, user.getUserId());
  }

  public static Map<String, Object> forUser(User user, List<String> scopes, String subject) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    if (scopes.contains("profile")) {
      claims.put("name", user.getUsername());
      claims.put("preferred_username", user.getUsername());
    }
    if (scopes.contains("email") && user.getEmail() != null) {
      claims.put("email", user.getEmail());
      claims.put("email_verified", user.isEmailVerified());
    }
    return claims;
  }

  /** Returns only explicitly requested optional identity claims, always retaining {@code sub}. */
  public static Map<String, Object> forRequestedUser(
      User user, String subject, OidcClaimsRequest.Request request, String destination) {
    Map<String, Object> available = new LinkedHashMap<>();
    if (user.getUsername() != null) {
      available.put("name", user.getUsername());
      available.put("preferred_username", user.getUsername());
    }
    if (user.getEmail() != null) {
      available.put("email", user.getEmail());
      available.put("email_verified", user.isEmailVerified());
    }
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    claims.putAll(request.select(destination, available));
    return claims;
  }

  /** Filters only optional OIDC identity fields; protocol and authorization metadata is separate. */
  public static void retainRequestedOptionalClaims(
      Map<String, Object> claims, Set<String> requested) {
    for (String optional : OidcClaimsRequest.SUPPORTED_CLAIMS) {
      if (!requested.contains(optional)) claims.remove(optional);
    }
  }
}
