package es.construk.auth.rs;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenErrors;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;

/**
 * Reads the access token from {@code Authorization: Bearer <token>} or, for DPoP-bound tokens
 * (RFC 9449), {@code Authorization: DPoP <token>}. Only the header is read (no query or form
 * parameter); several Authorization headers are refused. {@link BearerAuthenticationManager} then
 * checks that the scheme matches the token and verifies the proof.
 */
public final class DpopBearerTokenResolver implements BearerTokenResolver {
  private static final Pattern AUTHORIZATION =
      Pattern.compile("^(Bearer|DPoP) (?<token>[a-zA-Z0-9-._~+/]+=*)$", Pattern.CASE_INSENSITIVE);

  @Override
  public String resolve(HttpServletRequest request) {
    List<String> headers = Collections.list(request.getHeaders("Authorization"));
    if (headers.isEmpty()) return null;
    if (headers.size() != 1)
      throw new OAuth2AuthenticationException(
          BearerTokenErrors.invalidRequest("Found multiple Authorization headers"));
    String value = headers.get(0);
    if (!value.regionMatches(true, 0, "Bearer", 0, 6) && !isDpopScheme(request)) return null;
    Matcher matcher = AUTHORIZATION.matcher(value);
    if (!matcher.matches())
      throw new OAuth2AuthenticationException(BearerTokenErrors.invalidToken("Malformed token"));
    return matcher.group("token");
  }

  static boolean isDpopScheme(HttpServletRequest request) {
    String value = request.getHeader("Authorization");
    return value != null && value.regionMatches(true, 0, "DPoP ", 0, 5);
  }
}
