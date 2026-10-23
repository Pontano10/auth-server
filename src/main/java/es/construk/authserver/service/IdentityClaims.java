package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
    if (scopes.contains("email")) {
      if (user.getEmail() != null) claims.put("email", user.getEmail());
      claims.put("email_verified", user.isEmailVerified());
    }
    return claims;
  }
}
