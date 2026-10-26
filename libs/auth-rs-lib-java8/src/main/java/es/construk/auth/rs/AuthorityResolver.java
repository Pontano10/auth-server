package es.construk.auth.rs;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * Turns a {@link VerifiedBearer} into Spring authorities without widening them:
 *
 * <ul>
 *   <li>each granted scope becomes {@code SCOPE_<scope>};
 *   <li>application roles are read from {@code roles} (introspection) or {@code
 *       urn:construk:auth:authorization:v1.roles} (JWT), both already limited by Auth Server to the
 *       token's audience;
 *   <li>a role is kept only if it is well formed and belongs to the configured application, or,
 *       without one, if it is not a {@code ROLE_GLOBAL_*} role.
 * </ul>
 *
 * A free-form {@code authorities} claim is ignored, so a token cannot grant itself arbitrary
 * authorities.
 */
public final class AuthorityResolver {

  /** Versioned authorization claim of Auth Server JWT access tokens. */
  public static final String AUTHORIZATION_CLAIM = "urn:construk:auth:authorization:v1";

  private static final Pattern ROLE = Pattern.compile("ROLE_[A-Za-z0-9-]+_[A-Za-z0-9_.-]+");
  private static final Pattern SCOPE = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,128}");

  private AuthorityResolver() {}

  public static List<GrantedAuthority> resolve(VerifiedBearer bearer, BearerSettings settings) {
    Set<String> out = new LinkedHashSet<>();
    for (String scope : bearer.scopes()) {
      if (SCOPE.matcher(scope).matches()) out.add("SCOPE_" + scope);
    }
    String app = settings == null ? null : settings.application();
    for (String role : roles(bearer.claims())) {
      if (!ROLE.matcher(role).matches()) continue;
      boolean allowed =
          app != null ? role.startsWith("ROLE_" + app + "_") : !role.startsWith("ROLE_GLOBAL_");
      if (allowed) out.add(role);
    }
    List<GrantedAuthority> authorities = new ArrayList<>(out.size());
    out.forEach(a -> authorities.add(new SimpleGrantedAuthority(a)));
    return Compat.listCopy(authorities);
  }

  private static List<String> roles(Map<String, Object> claims) {
    List<String> roles = new ArrayList<>(BearerClaims.strings(claims.get("roles")));
    if (claims.get(AUTHORIZATION_CLAIM) instanceof Map<?, ?>) {
      Map<?, ?> authz = (Map<?, ?>) claims.get(AUTHORIZATION_CLAIM);
      roles.addAll(BearerClaims.strings(authz.get("roles")));
    }
    return roles;
  }
}
