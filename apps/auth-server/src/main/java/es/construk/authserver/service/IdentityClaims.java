package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserProfile;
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
    return forUser(user, scopes, subject, null);
  }

  /**
   * Adds the optional profile data the user chose to fill in: {@code name} (the display name, falling
   * back to the username), {@code locale} and {@code zoneinfo} with the {@code profile} scope, {@code phone_number} with the {@code phone} scope. Empty
   * values are never emitted.
   */
  public static Map<String, Object> forUser(
      User user, List<String> scopes, String subject, UserProfile profile) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    if (scopes.contains("profile")) {
      String displayName = profile == null ? null : profile.getDisplayName();
      claims.put("name", displayName != null && !displayName.isBlank() ? displayName.strip() : user.getUsername());
      claims.put("preferred_username", user.getUsername());
      if (profile != null) {
        putIfFilled(claims, "locale", profile.getLocale());
        putIfFilled(claims, "zoneinfo", profile.getTimeZone());
      }
    }
    if (scopes.contains("phone") && profile != null)
      putIfFilled(claims, "phone_number", profile.getPhone());
    if (scopes.contains("email") && user.getEmail() != null) {
      claims.put("email", user.getEmail());
      claims.put("email_verified", user.isEmailVerified());
    }
    return claims;
  }

  private static void putIfFilled(Map<String, Object> claims, String name, String value) {
    if (value != null && !value.isBlank()) claims.put(name, value);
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
