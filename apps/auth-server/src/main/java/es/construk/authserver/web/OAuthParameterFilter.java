package es.construk.authserver.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Reject ambiguous OAuth inputs before security filters and MVC choose parameter values. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 30)
public class OAuthParameterFilter extends OncePerRequestFilter {
  private static final Set<String> ENDPOINTS =
      Set.of("/token", "/introspect", "/revoke", "/logout");

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String path = request.getRequestURI().substring(request.getContextPath().length());
    if (ENDPOINTS.contains(path)
        && request.getParameterMap().values().stream().anyMatch(values -> values.length != 1)) {
      response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
      response.setContentType("application/json");
      response.getWriter().write("{\"error\":\"invalid_request\"}");
      return;
    }
    if ("/token".equals(path)) {
      Map<String, String[]> parameters = new LinkedHashMap<>();
      request
          .getParameterMap()
          .forEach(
              (name, values) -> {
                // Other OAuth inputs historically treat an exact empty value as omitted.
                // Resource Indicators require an actual absolute URI, so preserve an empty
                // value for the token service to reject as invalid_target.
                if (values.length == 1 && (!values[0].isEmpty() || "resource".equals(name)))
                  parameters.put(name, values.clone());
              });
      Map<String, String[]> normalized = Collections.unmodifiableMap(parameters);
      chain.doFilter(
          new HttpServletRequestWrapper(request) {
            @Override
            public String getParameter(String name) {
              String[] values = normalized.get(name);
              return values == null ? null : values[0];
            }

            @Override
            public String[] getParameterValues(String name) {
              String[] values = normalized.get(name);
              return values == null ? null : values.clone();
            }

            @Override
            public Enumeration<String> getParameterNames() {
              return Collections.enumeration(normalized.keySet());
            }

            @Override
            public Map<String, String[]> getParameterMap() {
              Map<String, String[]> copy = new LinkedHashMap<>();
              normalized.forEach((name, values) -> copy.put(name, values.clone()));
              return Collections.unmodifiableMap(copy);
            }
          },
          response);
      return;
    }
    chain.doFilter(request, response);
  }
}
