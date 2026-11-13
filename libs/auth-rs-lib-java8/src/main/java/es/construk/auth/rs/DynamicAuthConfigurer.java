package es.construk.auth.rs;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import javax.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.PathContainer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

@Slf4j
public final class DynamicAuthConfigurer {

  private DynamicAuthConfigurer() {}

  /**
   * Use this overload when policy changes must take effect without restarting the resource server.
   */
  public static void applyRules(
      AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry
          authz,
      EndpointPolicyClient client) {
    authz
        .requestMatchers(pathMatcher("/**"))
        .access(
            (authentication, context) ->
                new org.springframework.security.authorization.AuthorizationDecision(
                    allows(client.currentRules(), authentication.get(), context.getRequest())));
  }

  static boolean allows(
      List<SecurityRuleDto> rules,
      org.springframework.security.core.Authentication authentication,
      javax.servlet.http.HttpServletRequest request) {
    if (rules == null || authentication == null || !authentication.isAuthenticated()) return false;
    for (SecurityRuleDto rule : rules) {
      if (rule == null || normalizePattern(rule.pathPattern()) == null) return false;
      try {
        HttpMethod method = resolveHttpMethod(rule.httpMethod());
        if (rule.httpMethod() != null && !rule.httpMethod().trim().isEmpty() && method == null)
          return false;
        RequestMatcher matcher =
            method == null
                ? pathMatcher(rule.pathPattern())
                : pathMatcher(method, rule.pathPattern());
        if (matcher.matches(request))
          return Arrays.stream(normalizeAuthorities(rule.authorities()))
              .anyMatch(
                  required ->
                      authentication.getAuthorities().stream()
                          .anyMatch(actual -> required.equals(actual.getAuthority())));
      } catch (IllegalArgumentException invalidPolicy) {
        return false;
      }
    }
    return false;
  }

  public static void applyRules(
      AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry
          authz,
      List<SecurityRuleDto> rules) {
    if (rules == null || rules.isEmpty()) {
      authz.requestMatchers(pathMatcher("/**")).denyAll();
      return;
    }

    for (SecurityRuleDto rule : rules) {
      if (rule == null) {
        continue;
      }
      String pattern = normalizePattern(rule.pathPattern());
      if (pattern == null) {
        log.warn("Ignoring security rule with blank path pattern");
        continue;
      }

      String method = rule.httpMethod();
      AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizedUrl matcherRegistry;
      if (method == null || method.trim().isEmpty()) {
        matcherRegistry = authz.requestMatchers(pathMatcher(pattern));
      } else {
        HttpMethod httpMethod = resolveHttpMethod(method);
        if (httpMethod == null) {
          log.warn(
              "Invalid HTTP method '{}' for pattern '{}'. Denying this matcher.", method, pattern);
          authz.requestMatchers(pathMatcher(pattern)).denyAll();
          continue;
        }
        matcherRegistry = authz.requestMatchers(pathMatcher(httpMethod, pattern));
      }

      String[] authorities = normalizeAuthorities(rule.authorities());
      if (authorities.length == 0) {
        matcherRegistry.denyAll();
      } else {
        matcherRegistry.hasAnyAuthority(authorities);
      }
    }

    // Deny unmatched requests even when the consuming app uses a permissive fallback.
    authz.requestMatchers(pathMatcher("/**")).denyAll();
  }

  static HttpMethod resolveHttpMethod(String method) {
    if (method == null || method.trim().isEmpty()) {
      return null;
    }
    String normalized = method.trim().toUpperCase(Locale.ROOT);
    try {
      HttpMethod resolved = HttpMethod.valueOf(normalized);
      boolean knownMethod = Arrays.asList(HttpMethod.values()).contains(resolved);
      return knownMethod ? resolved : null;
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  static String[] normalizeAuthorities(List<String> authorities) {
    if (authorities == null || authorities.isEmpty()) {
      return new String[0];
    }
    return authorities.stream()
        .filter(Objects::nonNull)
        .map(String::trim)
        .filter(value -> !value.isEmpty())
        .distinct()
        .toArray(String[]::new);
  }

  private static String normalizePattern(String pattern) {
    if (pattern == null) {
      return null;
    }
    String trimmed = pattern.trim();
    return trimmed.isEmpty() ? null : trimmed;
  }

  private static RequestMatcher pathMatcher(String pattern) {
    PathPattern pathPattern = PathPatternParser.defaultInstance.parse(pattern);
    return request -> matches(pathPattern, request);
  }

  private static RequestMatcher pathMatcher(HttpMethod method, String pattern) {
    RequestMatcher pathMatcher = pathMatcher(pattern);
    return request ->
        method.equals(HttpMethod.resolve(request.getMethod())) && pathMatcher.matches(request);
  }

  private static boolean matches(PathPattern pattern, HttpServletRequest request) {
    String path = request.getServletPath();
    if (path == null) {
      path = "";
    }
    String pathInfo = request.getPathInfo();
    if (pathInfo != null) {
      path += pathInfo;
    }
    if (path.isEmpty()) {
      path = "/";
    }
    try {
      return pattern.matches(PathContainer.parsePath(path));
    } catch (IllegalArgumentException invalidRequestPath) {
      return false;
    }
  }
}
